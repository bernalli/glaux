"""Independent transaction builders and expected-effect assertions.

No encoding, digest or commitment helper from the system under test is used here;
SLH key generation and signing use the permitted oracle signer, checked by an independent
randomizer recomputation. The chosen transition entry is world.apply_action(world, ctx, action, profile=...).
Fixture dictionaries use snake case in Python and camel case in JSON; storage
keys and values are uint256 integers, serialized as minimal hexadecimal strings.
"""

from __future__ import annotations

import base64
import hmac
from collections.abc import Iterable, Sequence
from copy import deepcopy
from dataclasses import dataclass, fields, is_dataclass, replace
from functools import lru_cache
from hashlib import sha256
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_abi import encode
from eth_keys import keys
from eth_utils import keccak

ZERO = bytes(32)
ZERO_ADDRESS = bytes(20)
EP = bytes.fromhex("0000000071727de22e5e9d8baf0edac6f37da032")
CREATOR = bytes.fromhex("efc2c1444ebcc4db75e7613d20c6a62ff67a167c")
NICK = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
IMPL, ENTRY, P256_SOFT, SLH_VERIFIER = (i.to_bytes(20, "big") for i in range(1001, 1005))
COLD, CHECKS = (i.to_bytes(20, "big") for i in range(1005, 1007))
ORIGIN, BENEFICIARY, RECIPIENT = (i.to_bytes(20, "big") for i in range(1011, 1014))
TOKEN, TOKEN_OUT, NFT, MULTI, FUNGIBLE, ROUTER, REVERTER, CALLER, MODULE = (
    i.to_bytes(20, "big") for i in range(1021, 1030)
)
STATE_SLOT, ROOT_SLOT, MODULE_SLOT, MODULE_HASH_SLOT = (
    int.from_bytes(keccak(text="glaux.account." + name), "big") - 1
    for name in ("state", "pqRoot", "module", "moduleHash")
)
SCHEME_SLOT, SCHEME_HASH_SLOT = (
    int.from_bytes(keccak(text="glaux.account." + name), "big") - 1 for name in ("pqScheme", "pqSchemeHash")
)
INIT_POLICY_SLOT = int.from_bytes(keccak(text="glaux.account.initPolicy"), "big") - 1
PUBLISHED_SLOT = 0x950E3542763B5B6397DCE247DF4262E41D629B8AC6F68D02015A578F47699B6F
MODE_PQ, LOCK, ROTATED, UPGRADED, ANCHORED = (1 << i for i in range(56, 61))
MAX_NONCE, MAX_UPDATE = (1 << 40) - 1, (1 << 16) - 1
DEADLINE = 2000
SPEND_TYPE = "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
CALL_TYPE = "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)"
USEROP_DIGEST_TYPE = "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)"
MESSAGE_TYPE = "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)"
CONFIG_TYPE = "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)"
USEROP_TYPE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
BIRTH_TYPE = "GlauxBirth(bytes32 config,uint8 index,bytes32 subject)"
VOTE_TYPE = "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)"
SPEND_VOTE_TYPE = (
    "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
    "uint8 voterIndex,bytes32 voterSlotHash)"
)
USEROP_VOTE_TYPE = "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
MESSAGE_VOTE_TYPE = (
    "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
)
CONFIG_VOTE_TYPE = (
    "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
    "uint8 voterIndex,bytes32 voterSlotHash)"
)
RESERVE_CONFIG_VOTE_TYPE = (
    "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
    "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
)
# The readable vote struct of each operation family: its own members, then the seat of the voter.
READABLE_VOTE_TYPES = {
    SPEND_TYPE: SPEND_VOTE_TYPE,
    USEROP_DIGEST_TYPE: USEROP_VOTE_TYPE,
    MESSAGE_TYPE: MESSAGE_VOTE_TYPE,
    CONFIG_TYPE: CONFIG_VOTE_TYPE,
}
Call = tuple[bytes, int, bytes]


def word(value: int) -> bytes:
    """Encode an unsigned ABI word independently."""
    return value.to_bytes(32, "big")


def sel(name: str) -> bytes:
    """Compute a compact selector from its normative suffix."""
    return keccak(text="glaux." + name)[:4]


def error(name: str) -> bytes:
    """Compute exactly the four bytes of a zero-argument custom error."""
    return keccak(text=name + "()")[:4]


def fixture_error(code: int) -> bytes:
    """Encode the declared fixture error, including its uint8 ABI word."""
    return keccak(text="FixtureFailure(uint8)")[:4] + word(code)


def abi_call(signature: str, types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Construct a canonical ABI function call using an independent ABI library."""
    return keccak(text=signature)[:4] + encode(types, values)


def clone_init_code(impl: bytes = IMPL) -> bytes:
    """Build the fixed clone creation bytes directly from the interface."""
    return (
        bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
        + impl
        + bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    )


def clone_runtime(impl: bytes = IMPL) -> bytes:
    """Return the specified 52-byte runtime."""
    return clone_init_code(impl)[10:]


def create_address(c: bytes) -> bytes:
    """Derive the account address independently of the oracle."""
    return keccak(b"\xff" + NICK + c + keccak(clone_init_code()))[12:]


# Preimage of every account digest built by `digest`, and the reserve vector behind every declared
# INIT_RESERVE digest. A kind-4 key is handed a digest like every other kind; these tables let it sign the
# readable struct of the operation the digest stands for.
_PREIMAGES: dict[bytes, tuple[str, tuple[str, ...], tuple[Any, ...]]] = {}
_RESERVES: dict[bytes, tuple[bytes, int, tuple[bytes, ...]]] = {}


def digest(family: str, account: bytes, types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Hash a typed struct inside the account-bound intended-validator envelope."""
    struct = keccak(encode(["bytes32", *types], [keccak(text=family), *values]))
    d = keccak(b"\x19\x00" + account + struct)
    _PREIMAGES[d] = (family, tuple(types), tuple(values))
    return d


def domain_separator(account: bytes) -> bytes:
    """Construct the wallet domain of the account, which carries no chain id."""
    return keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "address"],
            [
                keccak(text="EIP712Domain(string name,string version,address verifyingContract)"),
                keccak(text="Glaux"),
                keccak(text="1"),
                account,
            ],
        )
    )


def typed_digest(account: bytes, family: str, types: Sequence[str], values: Sequence[Any]) -> bytes:
    """Hash a readable struct under the wallet domain: the message of a kind-4 signature.

    Every member must be atomic; a fixed array is passed already hashed, as a `bytes32` word.
    """
    struct = keccak(encode(["bytes32", *types], [keccak(text=family), *values]))
    return keccak(b"\x19\x01" + domain_separator(account) + struct)


def blind_authorize_digest(account: bytes, d: bytes) -> bytes:
    """Construct the retired envelope of an opaque digest, which no verification accepts any more."""
    return typed_digest(account, "GlauxAuthorize(bytes32 digest)", ["bytes32"], [d])


def declare_reserve(d: bytes, old_root: bytes, new_epoch: int, new_key_ids: Sequence[bytes]) -> None:
    """Record the reserve vector an INIT_RESERVE digest commits to, for its kind-4 voters."""
    _RESERVES[d] = (old_root, new_epoch, tuple(new_key_ids))


def reserve_vote_typed_digest(
    account: bytes,
    update_nonce: int,
    old_root: bytes,
    new_epoch: int,
    new_key_ids: Sequence[bytes],
    new_salt: bytes,
    index: int,
    slot: bytes,
) -> bytes:
    """Hash the readable INIT_RESERVE vote; the four identifiers enter as the hash of their concatenation."""
    assert len(new_key_ids) == 4 and all(len(key_id) == 32 for key_id in new_key_ids)
    return typed_digest(
        account,
        RESERVE_CONFIG_VOTE_TYPE,
        ["uint16", "bytes32", "uint32", "bytes32", "bytes32", "uint8", "bytes32"],
        [update_nonce, old_root, new_epoch, keccak(b"".join(new_key_ids)), new_salt, index, slot],
    )


def readable_digest(account: bytes, d: bytes) -> bytes:
    """Return the message a kind-4 key signs in place of the account digest `d`.

    A birth or a configuration change is signed as its own struct, a vote as the vote struct of the operation
    it approves. A digest with no readable form falls back to the retired blind envelope, so its signature
    stays well formed and is rejected.
    """
    family, types, values = _PREIMAGES.get(d, ("", (), ()))
    if family in (BIRTH_TYPE, CONFIG_TYPE):
        return typed_digest(account, family, types, values)
    if family == VOTE_TYPE:
        operation, index, slot = values
        op_family, op_types, op_values = _PREIMAGES.get(operation, ("", (), ()))
        if op_family == CONFIG_TYPE and op_values[1] == 4:
            if operation in _RESERVES:
                old_root, new_epoch, new_key_ids = _RESERVES[operation]
                return reserve_vote_typed_digest(
                    account, op_values[0], old_root, new_epoch, new_key_ids, op_values[4], index, slot
                )
        elif op_family in READABLE_VOTE_TYPES:
            return typed_digest(
                account, READABLE_VOTE_TYPES[op_family], [*op_types, "uint8", "bytes32"], [*op_values, index, slot]
            )
    return blind_authorize_digest(account, d)


@dataclass(frozen=True)
class Key:
    """A deliberately public deterministic test key, never a user credential."""

    kind: int = 3
    secret: int = 1

    @property
    def key(self) -> bytes:
        """Expose the public key in the compact grammar's representation."""
        if self.kind in (1, 2):
            p = ec.derive_private_key(self.secret, ec.SECP256R1()).public_key().public_numbers()
            return word(p.x) + word(p.y)
        return keys.PrivateKey(word(self.secret)).public_key.to_canonical_address()

    @property
    def slot_hash(self) -> bytes:
        """Commit to both the kind and public material."""
        return keccak(bytes([self.kind]) + self.key)

    def sign(self, d: bytes, account: bytes) -> bytes:
        """Sign and verify using independent libraries before emitting compact bytes.

        Kind 4 signs the readable struct that `d` stands for, as typed data of the account.
        """
        if self.kind in (3, 4):
            message = readable_digest(account, d) if self.kind == 4 else d
            private = keys.PrivateKey(word(self.secret))
            signature = private.sign_msg_hash(message)
            assert signature.verify_msg_hash(message, private.public_key)
            return word(signature.r) + word(signature.s | (signature.v << 255))
        prefix = b""
        message = d
        if self.kind == 2:
            ad = bytes(32) + b"\x05" + bytes(4)
            fields_data = b'"origin":"https://example.invalid"'
            cdj = (
                b'{"type":"webauthn.get","challenge":"'
                + base64.urlsafe_b64encode(d).rstrip(b"=")
                + b'",'
                + fields_data
                + b"}"
            )
            message = sha256(ad + sha256(cdj).digest()).digest()
            prefix = bytes([len(ad)]) + ad + len(fields_data).to_bytes(2, "big") + fields_data
        private = ec.derive_private_key(self.secret, ec.SECP256R1())
        algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)
        signature = private.sign(message, algorithm)
        private.public_key().verify(signature, message, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(signature)
        return prefix + word(r) + word(s)


@dataclass(frozen=True)
class Config:
    """Public configuration preimages used only to build independent test inputs."""

    keys: tuple[Key, ...] = (Key(3, 1), Key(3, 2), Key(3, 3))
    salt: bytes = word(11)
    key_ids: tuple[bytes, ...] = (ZERO, ZERO, ZERO, ZERO)
    pq_epoch: int = 0

    @property
    def slot_hashes(self) -> tuple[bytes, ...]:
        """Return all typed slot commitments."""
        return tuple(key.slot_hash for key in self.keys)

    @property
    def pq_root(self) -> bytes:
        """Compute the full reserve root including its epoch."""
        if not any(k != ZERO for k in self.key_ids):
            return ZERO
        return keccak(b"\x12" + self.pq_epoch.to_bytes(4, "big") + b"".join(self.key_ids))

    @property
    def x(self) -> bytes:
        """Compute the opaque salt-and-reserve commitment."""
        return keccak(b"\x11" + self.pq_root + self.salt)

    @property
    def c(self) -> bytes:
        """Compute the full configuration commitment."""
        return keccak(b"\x10" + bytes([len(self.keys)]) + b"".join(self.slot_hashes) + self.x)

    @property
    def address(self) -> bytes:
        """Derive the birth address for this particular configuration."""
        return create_address(self.c)

    def curve_opening(self, pair: tuple[int, int] = (0, 1)) -> bytes:
        """Encode revealed keys and opaque hashes in slot order."""
        a, b = pair
        hdr = a | (b << 2) | (int(len(self.keys) == 4) << 4)
        body = b"".join(bytes([k.kind]) + k.key if j in pair else k.slot_hash for j, k in enumerate(self.keys))
        return bytes([hdr]) + body + self.x

    def hash_opening(self) -> bytes:
        """Encode the public opening, including its epoch and all four identifiers."""
        return (
            bytes([len(self.keys)])
            + b"".join(self.slot_hashes)
            + self.pq_epoch.to_bytes(4, "big")
            + b"".join(self.key_ids)
            + self.salt
        )

    def changed(
        self,
        op: int,
        index: int,
        new_key: Key = Key(3, 4),
        new_salt: bytes = word(22),
        new_key_ids: tuple[bytes, ...] = (word(1), word(2), ZERO, ZERO),
    ) -> Config:
        """Build only the successor preimage; never apply effects to a world."""
        updated = list(self.keys)
        if op == 1:
            updated[index] = new_key
        elif op == 2:
            updated.append(new_key)
        elif op == 3:
            updated = updated[:3]
        return Config(
            tuple(updated), new_salt, new_key_ids if op == 4 else self.key_ids, 1 if op == 4 else self.pq_epoch
        )


def calls_bytes(calls: Sequence[Call]) -> bytes:
    """Encode compact calls with canonical minimal value lengths."""
    chunks = [bytes([len(calls)])]
    for to, value, data in calls:
        size = (value.bit_length() + 7) // 8
        chunks.append(
            to
            + bytes([size])
            + value.to_bytes(size, "big")
            + (120_000).to_bytes(4, "big")
            + len(data).to_bytes(3, "big")
            + data
        )
    return b"".join(chunks)


def calls_hash(calls: Sequence[Call]) -> bytes:
    """Compute the ordered list of independently ABI-encoded call hashes."""
    return keccak(
        b"".join(
            keccak(
                encode(
                    ["bytes32", "address", "uint256", "uint32", "bytes32"],
                    [keccak(text=CALL_TYPE), to, value, 120_000, keccak(data)],
                )
            )
            for to, value, data in calls
        )
    )


def spend_digest(account: bytes, chain_id: int, nonce: int, valid_until: int, calls: Sequence[Call]) -> bytes:
    """Build the native authorization digest, independent of the transport."""
    return digest(
        SPEND_TYPE,
        account,
        ["uint256", "uint64", "uint40", "bytes32"],
        [chain_id, nonce, valid_until, calls_hash(calls)],
    )


def message_digest(account: bytes, chain_id: int, message: bytes, valid_until: int = DEADLINE) -> bytes:
    """Build a message-wrapper digest."""
    return digest(MESSAGE_TYPE, account, ["uint256", "bytes32", "uint40"], [chain_id, message, valid_until])


def userop_digest(account: bytes, op_hash: bytes, valid_until: int = DEADLINE) -> bytes:
    """Build a user-operation authorization digest."""
    return digest(USEROP_DIGEST_TYPE, account, ["bytes32", "uint40"], [op_hash, valid_until])


def vote_digest(account: bytes, operation: bytes, index: int, slot: bytes) -> bytes:
    """Independently ABI-encode the current voter's authorization."""
    return digest(VOTE_TYPE, account, ["bytes32", "uint8", "bytes32"], [operation, index, slot])


def wrapper(
    cfg: Config, d: bytes, valid_until: int = DEADLINE, pair: tuple[int, int] = (0, 1), account: bytes | None = None
) -> bytes:
    """Encode the common wrapper signature without consulting a tested encoder."""
    account = cfg.address if account is None else account
    return (
        valid_until.to_bytes(5, "big")
        + cfg.curve_opening(pair)
        + b"".join(cfg.keys[i].sign(vote_digest(account, d, i, cfg.keys[i].slot_hash), account) for i in pair)
    )


def spend(
    cfg: Config,
    account: bytes | None = None,
    nonce: int = 0,
    chain_id: int = 1,
    valid_until: int = DEADLINE,
    calls: Sequence[Call] = (),
    pair: tuple[int, int] = (0, 1),
) -> bytes:
    """Build an authorized native spend, including recomputed signatures."""
    account = cfg.address if account is None else account
    d = spend_digest(account, chain_id, nonce, valid_until, calls)
    return sel("spend") + wrapper(cfg, d, valid_until, pair, account) + calls_bytes(calls)


def update(
    cfg: Config,
    op: int = 1,
    index: int = 2,
    new_key: Key = Key(3, 4),
    new_salt: bytes = word(22),
    new_key_ids: tuple[bytes, ...] = (word(1), word(2), ZERO, ZERO),
    update_nonce: int = 1,
    account: bytes | None = None,
    pair: tuple[int, int] = (0, 1),
) -> tuple[bytes, Config]:
    """Build a signed update block and the independently derived successor preimage."""
    if op == 4:
        from scripts.oracle.tests.birth_support import reserve_update

        return reserve_update(
            cfg, new_key_ids, account=account, update_nonce=update_nonce, new_salt=new_salt, pair=pair
        )
    account = cfg.address if account is None else account
    following = cfg.changed(op, index, new_key, new_salt, new_key_ids)
    subject = new_key.slot_hash if op in (1, 2) else following.pq_root if op == 4 else ZERO
    d = digest(
        CONFIG_TYPE,
        account,
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [update_nonce, op, index, subject, new_salt],
    )
    block = (
        cfg.curve_opening(pair)
        + b"".join(cfg.keys[i].sign(vote_digest(account, d, i, cfg.keys[i].slot_hash), account) for i in pair)
        + bytes([op, index])
        + cfg.pq_root
        + cfg.salt
        + new_salt
    )
    if op in (1, 2):
        block += bytes([new_key.kind]) + new_key.key + new_key.sign(d, account)
    elif op == 4:
        block += b"".join(new_key_ids)
    return block, following


def update_spend(blocks: Sequence[bytes], spend_data: bytes) -> bytes:
    """Aggregate original update authorizations followed by a final spend body."""
    return sel("updateAndSpend") + bytes([len(blocks)]) + b"".join(blocks) + spend_data[4:]


def exec4337(cfg: Config, calls: Sequence[Call] = (), update_nonce: int = 0) -> bytes:
    """Encode the immutable execution guards and compact calls."""
    return sel("execute4337WithCallGas") + cfg.c + update_nonce.to_bytes(2, "big") + calls_bytes(calls)


def entry_data(cfg: Config, account_data: bytes = b"", include_birth: bool = True) -> bytes:
    """Encode Entry's birth commitment, optional opening, and account data."""
    from scripts.oracle.tests.birth_support import birth as birth_segment

    birth = birth_segment(cfg) if include_birth else b""
    return cfg.c + len(birth).to_bytes(2, "big") + birth + account_data


def op_tuple(op: dict[str, Any]) -> tuple[Any, ...]:
    """Order the nine packed operation fields exactly as the canonical ABI."""
    return tuple(
        op[k]
        for k in (
            "sender",
            "nonce",
            "initCode",
            "callData",
            "accountGasLimits",
            "preVerificationGas",
            "gasFees",
            "paymasterAndData",
            "signature",
        )
    )


def userop_hash(op: dict[str, Any], chain_id: int = 1) -> bytes:
    """Implement the reference packed hash formula using only independent ABI primitives."""
    inner = keccak(
        encode(
            ["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
            [
                op["sender"],
                op["nonce"],
                keccak(op["initCode"]),
                keccak(op["callData"]),
                op["accountGasLimits"],
                op["preVerificationGas"],
                op["gasFees"],
                keccak(op["paymasterAndData"]),
            ],
        )
    )
    return keccak(encode(["bytes32", "address", "uint256"], [inner, EP, chain_id]))


def user_op(
    cfg: Config,
    call_data: bytes | None = None,
    nonce: int = 0,
    init_code: bytes = b"",
    chain_id: int = 1,
    valid_until: int = DEADLINE,
    account: bytes | None = None,
) -> dict[str, Any]:
    """Produce a zero-fee operation signed over its exact final calldata."""
    account = cfg.address if account is None else account
    op = {
        "sender": account,
        "nonce": nonce,
        "initCode": init_code,
        "callData": exec4337(cfg) if call_data is None else call_data,
        "accountGasLimits": word((1_000_000 << 128) | 1_000_000),
        "preVerificationGas": 30_000,
        "gasFees": ZERO,
        "paymasterAndData": b"",
        "signature": b"",
    }
    op["signature"] = wrapper(
        cfg, userop_digest(account, userop_hash(op, chain_id), valid_until), valid_until, account=account
    )
    return op


def handle_ops(ops: Sequence[dict[str, Any]], beneficiary: bytes = BENEFICIARY) -> bytes:
    """Encode handleOps without using the oracle's entrypoint helpers."""
    return abi_call(
        "handleOps(" + USEROP_TYPE + "[],address)",
        [USEROP_TYPE + "[]", "address"],
        [[op_tuple(op) for op in ops], beneficiary],
    )


def inner_handle_op(op: dict[str, Any], chain_id: int = 1) -> bytes:
    """Encode the vendored static UserOpInfo tuple with its two unknown words zeroed.

    MemoryUserOp occupies ten words; the leading callData offset occupies one.
    userOpHash and prefund follow the ten words, so contextOffset and preOpGas
    are words 13 and 14 after the selector. The context offset is word 15.
    """
    memory_type = "(address,uint256,uint256,uint256,uint256,uint256,uint256,address,uint256,uint256)"
    info_type = "(" + memory_type + ",bytes32,uint256,uint256,uint256)"
    limits = int.from_bytes(op["accountGasLimits"], "big")
    fees = int.from_bytes(op["gasFees"], "big")
    memory_op = (
        op["sender"],
        op["nonce"],
        limits >> 128,
        limits & ((1 << 128) - 1),
        0,
        0,
        op["preVerificationGas"],
        ZERO_ADDRESS,
        fees & ((1 << 128) - 1),
        fees >> 128,
    )
    info = (memory_op, userop_hash(op, chain_id), 0, 0, 0)
    return abi_call(
        "innerHandleOp(bytes," + info_type + ",bytes)", ["bytes", info_type, "bytes"], [op["callData"], info, b""]
    )


def validate_call(op: dict[str, Any], user_op_hash: bytes | None = None, missing: int = 0) -> bytes:
    """Encode the validation wrapper with an explicit missing-funds value."""
    op_hash = userop_hash(op) if user_op_hash is None else user_op_hash
    return abi_call(
        "validateUserOp(" + USEROP_TYPE + ",bytes32,uint256)",
        [USEROP_TYPE, "bytes32", "uint256"],
        [op_tuple(op), op_hash, missing],
    )


def message_call(message: bytes, signature: bytes) -> bytes:
    """Encode the message wrapper with canonical dynamic bytes."""
    return abi_call("isValidSignature(bytes32,bytes)", ["bytes32", "bytes"], [message, signature])


def make_world(
    cfg: Config = Config(), account: bytes | None = None, state: int | None = None, anchored: bool = True
) -> Any:
    """Declare a complete finite test domain; never infer undeclared zero entries."""
    from scripts.oracle.glaux_oracle import world

    account = cfg.address if account is None else account
    addresses = (
        ZERO_ADDRESS,
        account,
        EP,
        CREATOR,
        NICK,
        IMPL,
        ENTRY,
        P256_SOFT,
        SLH_VERIFIER,
        COLD,
        CHECKS,
        ORIGIN,
        BENEFICIARY,
        RECIPIENT,
        TOKEN,
        TOKEN_OUT,
        NFT,
        MULTI,
        FUNGIBLE,
        ROUTER,
        REVERTER,
        CALLER,
        MODULE,
    )
    accounts = {}
    for address in addresses:
        accounts[address] = world.AccountEntry("eoa", 0, 0, 0, keccak(b""), {}, {})
    for address in (ORIGIN, BENEFICIARY):
        accounts[address] = replace(accounts[address], balance=10**9)
    kinds = {
        EP: "entrypoint",
        CREATOR: "sender_creator",
        NICK: "nick",
        IMPL: "glaux_impl",
        ENTRY: "glaux_entry",
        P256_SOFT: "p256_soft",
        SLH_VERIFIER: "slh_verifier",
        COLD: "glaux_cold",
        CHECKS: "glaux_checks",
        TOKEN: "erc20",
        TOKEN_OUT: "erc20",
        NFT: "erc721",
        MULTI: "erc1155",
        FUNGIBLE: "erc777",
        ROUTER: "router",
        REVERTER: "reverter",
        CALLER: "caller",
        MODULE: "module",
    }
    for address, kind in kinds.items():
        accounts[address] = world.AccountEntry(kind, 0, 1, 1, keccak(kind.encode()), {}, {})
    st = (ANCHORED | ROTATED | (int.from_bytes(cfg.c, "big") & ~((1 << 64) - 1))) if anchored else 0
    if state is not None:
        st = state
    accounts[account] = world.AccountEntry(
        "glaux_account",
        10**6,
        1,
        52,
        keccak(clone_runtime()),
        {
            STATE_SLOT: st,
            ROOT_SLOT: int.from_bytes(cfg.pq_root, "big") if anchored else 0,
            MODULE_SLOT: 0,
            MODULE_HASH_SLOT: 0,
            PUBLISHED_SLOT: 0,
            INIT_POLICY_SLOT: 0,
            SCHEME_SLOT: 0,
            SCHEME_HASH_SLOT: 0,
        },
        {"impl": IMPL},
    )

    def balances() -> dict[bytes, int]:
        """Allocate a fresh explicitly declared balance map for each asset."""
        return {a: 1000 if a in (account, ROUTER) else 0 for a in addresses}

    def operators() -> dict[bytes, dict[bytes, bool]]:
        """Allocate independent rows of explicit operator permissions."""
        return {a: {b: False for b in addresses} for a in addresses}

    for token in (TOKEN, TOKEN_OUT):
        accounts[token].fixture.update(
            {"mode": "revert", "balances": balances(), "allowances": {a: {b: 0 for b in addresses} for a in addresses}}
        )
    accounts[NFT].fixture.update(
        {"owners": {1: account, 2: account}, "approvals": {1: ZERO_ADDRESS, 2: ZERO_ADDRESS}, "operators": operators()}
    )
    accounts[MULTI].fixture.update({"balances": {1: balances(), 2: balances()}, "operators": operators()})
    accounts[FUNGIBLE].fixture.update({"balances": balances(), "implementers": {a: ZERO_ADDRESS for a in addresses}})
    accounts[REVERTER].fixture.update({"revert_data": b"fixture revert"})
    accounts[CALLER].fixture.update({"target": RECIPIENT, "data": b"", "value": 0, "mode": "bubble"})
    accounts[MODULE].fixture.update({"behavior": "echo", "slot": 123, "value": 456, "revert_data": b"module revert"})
    accounts[EP].fixture.update(
        {"deposits": {a: (0, False, 0, 0, 0) for a in addresses}, "nonces": {a: {0: 0, 1: 0} for a in addresses}}
    )
    return world.WorldState(
        {"impl": IMPL, "entry": ENTRY, "p256_soft": P256_SOFT, "slh_verifier": SLH_VERIFIER,
         "cold": COLD, "checks": CHECKS},
        accounts,
    )


def context(chain_id: int = 1, timestamp: int = 1000) -> Any:
    """Build the zero-fee block context mandated by the model."""
    from scripts.oracle.glaux_oracle import world

    return world.WorldContext(chain_id, 100, timestamp, 0, BENEFICIARY, word(17), 0)


def run(
    pre: Any,
    data: bytes,
    to: bytes | None = None,
    sender: bytes = ORIGIN,
    value: int = 0,
    ctx: Any = None,
    *,
    profile: Any = None,
) -> Any:
    """Call the one chosen transition API, never adapt to a failing implementation.

    The row tests built on this helper pin the rows of the specification: `profile` is `Profile.SPEC` unless the
    test names another one. A test of the v0.4.0 runtime passes `profile=Profile.V04`; the oracle API itself
    (`world.apply_action`) always receives the profile explicitly.
    """
    from scripts.oracle.glaux_oracle import world
    from scripts.oracle.glaux_oracle.machine import Profile

    if to is None:
        to = next(a for a, entry in pre.accounts.items() if entry.kind == "glaux_account")
    ctx = context() if ctx is None else ctx
    action = world.Action(sender, to, value, data, 10_000_000)
    saved = deepcopy(pre)
    result = world.apply_action(pre, ctx, action, profile=Profile.SPEC if profile is None else profile)
    assert pre == saved, "Transition mutated its input world"
    assert result.world is not pre
    assert result.world.accounts[sender].nonce == pre.accounts[sender].nonce + 1
    user_event = keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
    for log in result.events:
        if log.address == EP and log.topics and log.topics[0] == user_event:
            assert log.unmodelled_words == (3,)
            assert len(log.data) == 128
            assert log.data[96:] == ZERO
        else:
            assert log.unmodelled_words == ()
    handle_selector = keccak(text="handleOps(" + USEROP_TYPE + "[],address)")[:4]
    handle_frames = [
        (index, frame)
        for index, frame in enumerate(result.frames)
        if frame.to == EP and frame.input[:4] == handle_selector
    ]
    assert len(result.user_ops) == len(handle_frames)
    for call, (index, frame) in zip(result.user_ops, handle_frames, strict=True):
        assert call.frame_index == index
        assert call.status == frame.status
        for op in call.results:
            assert op.actual_gas_cost == 0
            assert op.actual_gas_used is None
    return result


def assert_rollback(result: Any, pre: Any, sender: bytes = ORIGIN) -> None:
    """Require whole-frame rollback, preserving only the origin transaction nonce."""
    expected = deepcopy(pre)
    expected.accounts[sender] = replace(expected.accounts[sender], nonce=pre.accounts[sender].nonce + 1)
    assert result.world == expected
    assert not result.events
    assert all(write.reverted for write in result.writes)


def assert_revert(result: Any, pre: Any, code_name: str, sender: bytes = ORIGIN) -> None:
    """Require the exact custom-error selector and complete atomic rollback."""
    assert result.status == "revert"
    assert result.returndata == error(code_name)
    assert_rollback(result, pre, sender)


def assert_core(
    result: Any,
    pre: Any,
    account: bytes,
    nonce_delta: int = 0,
    update_delta: int = 0,
    allowed_slots: Iterable[int] = (),
    root: bytes | int | None = None,
) -> None:
    """Assert counter separation, reserved flags, reserve immutability and write whitelists."""
    assert result.status == "success"
    before = pre.accounts[account].storage
    after = result.world.accounts[account].storage
    old, new = before.get(STATE_SLOT, 0), after.get(STATE_SLOT, 0)
    assert new & MAX_NONCE == (old & MAX_NONCE) + nonce_delta
    assert (new >> 40) & MAX_UPDATE == ((old >> 40) & MAX_UPDATE) + update_delta
    assert new & (7 << 61) == old & (7 << 61) == 0
    assert new & UPGRADED == old & UPGRADED
    assert new & ANCHORED >= old & ANCHORED
    assert new & MODE_PQ == old & MODE_PQ
    if not old & LOCK:
        assert not new & LOCK
    expected_root = (
        before.get(ROOT_SLOT, 0) if root is None else int.from_bytes(root, "big") if isinstance(root, bytes) else root
    )
    assert after.get(ROOT_SLOT, 0) == expected_root
    allowed = set(allowed_slots)
    for w in result.writes:
        if w.address == account and not w.reverted:
            assert w.slot in allowed
    for slot in before.keys() | after.keys():
        if slot not in allowed:
            assert before.get(slot, 0) == after.get(slot, 0)


def _camel(name: str) -> str:
    first, *rest = name.split("_")
    return first + "".join(part.title() for part in rest)


def _json_value(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return hex(value)
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if is_dataclass(value):
        return {
            _camel(f.name): _json_value(getattr(value, f.name))
            for f in fields(value)
            if not (f.name == "runtime_code" and getattr(value, f.name) is None)
        }
    if isinstance(value, dict):
        return {(_camel(k) if isinstance(k, str) else _json_value(k)): _json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(v) for v in value]
    return value


def world_json(value: Any) -> dict[str, Any]:
    """Serialize the declared world schema independently of the tested reader."""
    return _json_value(value)


def context_json(value: Any) -> dict[str, Any]:
    """Serialize all seven explicit context fields."""
    return _json_value(value)


def action_json(value: Any) -> dict[str, Any]:
    """Serialize a standalone action including its calldata."""
    return _json_value(value)


def frame_json(value: Any) -> dict[str, Any]:
    """Serialize every frame field, including explicit unknown input word indices."""
    return _json_value(value)


PQ_CERT_TYPE = "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)"
MIGRA_TYPE = "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
PQ_SPEND_TYPE = "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
PQ_MODULE_TYPE = (
    "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
)
MAX_PQ_EPOCH = (1 << 32) - 1


@lru_cache(maxsize=None)
def _pq_keypair(index: int) -> tuple[Any, bytes]:
    from scripts.oracle.glaux_oracle import slh

    secret, public = slh.keypair(bytes([index + 1]) * 48)
    assert isinstance(public, bytes) and len(public) == 32
    return secret, public


@lru_cache(maxsize=None)
def _pq_signature(index: int, message: bytes) -> bytes:
    from scripts.oracle.glaux_oracle import slh

    assert len(message) == 32
    secret, public = _pq_keypair(index)
    signature = slh.sign(secret, message)
    assert isinstance(signature, bytes) and len(signature) == 7856
    # Independent check of the pure, empty-context, 32-byte message encoding (FIPS 205 PRF_msg).
    assert secret[32:] == public
    randomizer = hmac.new(secret[16:32], secret[32:48] + b"\x00\x00" + message, sha256).digest()[:16]
    assert signature[:16] == randomizer
    return signature


class PqSigner:
    """Memoized real signatures; only key generation and signing use the permitted signer."""

    def public(self, index: int) -> bytes:
        """Return one public test key generated once from its fixed 48-byte seed."""
        return _pq_keypair(index)[1]

    def sign(self, index: int, message: bytes) -> bytes:
        """Reuse exactly one signature per key and digest across the entire process."""
        return _pq_signature(index, message)

    @property
    def key_ids(self) -> tuple[bytes, ...]:
        """Compute four genuine fingerprints without importing commitment code."""
        return tuple(keccak(self.public(i)) for i in range(4))

    def key_index(self, key_id: bytes) -> int:
        """Locate a declared test fingerprint in a small fixed key bank."""
        for i in range(6):
            if keccak(self.public(i)) == key_id:
                return i
        raise ValueError("Fingerprint has no declared test signing key")

    def pair(
        self, message: bytes, indices: tuple[int, int] = (0, 1), key_indices: tuple[int, int] | None = None
    ) -> bytes:
        """Encode the two positions and real signatures on the exact supplied digest."""
        keys_used = indices if key_indices is None else key_indices
        return b"".join(
            bytes([position]) + self.public(key) + self.sign(key, message)
            for position, key in zip(indices, keys_used, strict=True)
        )


@pytest.fixture(scope="module")
def pq_signer() -> PqSigner:
    """Provide a module-scoped signer backed by process-wide key/signature caches."""
    return PqSigner()


def pq_config(signer: PqSigner, epoch: int = 1) -> Config:
    """Build a curve configuration with a real four-key reserve."""
    return Config(key_ids=signer.key_ids, pq_epoch=epoch)


def pq_opening(cfg: Config) -> bytes:
    """Encode exactly the epoch and four identifiers, without curve material."""
    return cfg.pq_epoch.to_bytes(4, "big") + b"".join(cfg.key_ids)


def pq_state(cfg: Config, mode_pq: bool = False, rotated: bool = True, nonce: int = 0, update_nonce: int = 0) -> int:
    """Declare a harness state; PQ authority remains the separate full root."""
    value = ANCHORED | nonce | (update_nonce << 40) | (MODE_PQ if mode_pq else 0)
    if rotated:
        value |= ROTATED | (int.from_bytes(cfg.c, "big") & ~((1 << 64) - 1))
    return value


def _sign_config_pair(cfg: Config, signer: PqSigner, message: bytes, pair: tuple[int, int]) -> bytes:
    indices = tuple(signer.key_index(cfg.key_ids[i]) for i in pair)
    return signer.pair(message, pair, indices)


def pq_cert_block(
    cfg: Config,
    new_key_ids: tuple[bytes, ...],
    signer: PqSigner,
    account: bytes | None = None,
    mode_pq: bool = False,
    pair: tuple[int, int] = (0, 1),
) -> tuple[bytes, Config]:
    """Sign a certificate and independently derive its next reserve preimage."""
    account = cfg.address if account is None else account
    following = replace(cfg, key_ids=new_key_ids, pq_epoch=cfg.pq_epoch + 1)
    d = digest(PQ_CERT_TYPE, account, ["bytes32", "bytes32"], [cfg.pq_root, following.pq_root])
    opening = pq_opening(cfg) if mode_pq else cfg.hash_opening()
    from scripts.oracle.tests.birth_support import CERTKEY, new_mask, proof

    raw = opening + b"".join(new_key_ids) + _sign_config_pair(cfg, signer, d, pair)
    for i in range(4):
        if new_mask(cfg.key_ids, new_key_ids) & (1 << i):
            pk = signer.public(signer.key_index(new_key_ids[i]))
            dk = digest(
                CERTKEY,
                account,
                ["bytes32", "bytes32", "uint8", "bytes32"],
                [cfg.pq_root, following.pq_root, i, new_key_ids[i]],
            )
            raw += proof(i, pk, dk)
    return raw, following


def pq_certs(blocks: Sequence[bytes]) -> bytes:
    """Wrap the independently encoded certificate blocks in the compact operation."""
    return sel("pqCert") + bytes([len(blocks)]) + b"".join(blocks)


def pq_migra(
    cfg: Config,
    signer: PqSigner,
    account: bytes | None = None,
    certificates: Sequence[bytes] = (),
    module: bytes = ZERO_ADDRESS,
    module_hash: bytes = ZERO,
    pair: tuple[int, int] = (0, 1),
    init_policy_hash: bytes = ZERO,
    *, v04: bool = False,
) -> bytes:
    """Sign migration on the final root, preserving the supplied certificate bytes."""
    account = cfg.address if account is None else account
    if v04:
        old_type = "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)"
        d = digest(old_type, account, ["bytes32", "address", "bytes32"], [cfg.pq_root, module, module_hash])
    else:
        d = digest(
            MIGRA_TYPE, account, ["bytes32", "address", "bytes32", "bytes32"],
            [cfg.pq_root, module, module_hash, init_policy_hash],
        )
    return (
        sel("migra")
        + bytes([len(certificates)])
        + b"".join(certificates)
        + pq_opening(cfg)
        + module
        + module_hash
        + (b"" if v04 else init_policy_hash)
        + _sign_config_pair(cfg, signer, d, pair)
    )


def pq_spend_digest(
    cfg: Config,
    account: bytes,
    nonce: int = 0,
    chain_id: int = 1,
    valid_until: int = DEADLINE,
    calls: Sequence[Call] = (),
) -> bytes:
    """Bind PQ spending to the full reserve root as well as the ordinary spend domain."""
    return digest(
        PQ_SPEND_TYPE,
        account,
        ["bytes32", "uint256", "uint64", "uint40", "bytes32"],
        [cfg.pq_root, chain_id, nonce, valid_until, calls_hash(calls)],
    )


def pq_spend(
    cfg: Config,
    signer: PqSigner,
    account: bytes | None = None,
    nonce: int = 0,
    chain_id: int = 1,
    valid_until: int = DEADLINE,
    calls: Sequence[Call] = (),
    pair: tuple[int, int] = (0, 1),
) -> bytes:
    """Build a PQ spend using only independent encodings and the permitted signer."""
    account = cfg.address if account is None else account
    d = pq_spend_digest(cfg, account, nonce, chain_id, valid_until, calls)
    return (
        sel("pqSpend")
        + valid_until.to_bytes(5, "big")
        + pq_opening(cfg)
        + _sign_config_pair(cfg, signer, d, pair)
        + calls_bytes(calls)
    )


def pq_module(
    cfg: Config,
    signer: PqSigner,
    account: bytes | None = None,
    module: bytes = MODULE,
    module_hash: bytes = keccak(b"module"),
    module_epoch: int = 1,
    pair: tuple[int, int] = (0, 1),
    init_policy_hash: bytes = ZERO,
) -> bytes:
    """Encode a module authorization with its explicitly supplied next epoch."""
    account = cfg.address if account is None else account
    d = digest(
        PQ_MODULE_TYPE,
        account,
        ["bytes32", "uint32", "address", "bytes32", "bytes32"],
        [cfg.pq_root, module_epoch, module, module_hash, init_policy_hash],
    )
    prefix = sel("pqSetModule") + pq_opening(cfg) + module + module_hash + init_policy_hash
    return prefix + _sign_config_pair(cfg, signer, d, pair)


def assert_pq(
    result: Any, pre: Any, account: bytes, expected_state: int, expected_root: bytes, allowed_slots: Iterable[int]
) -> None:
    """Check exact state/root and committed SSTORE scope, including retained counter bits."""
    assert result.status == "success"
    before, after = pre.accounts[account].storage, result.world.accounts[account].storage
    assert after[STATE_SLOT] == expected_state
    assert after[ROOT_SLOT] == int.from_bytes(expected_root, "big")
    assert not after[STATE_SLOT] & (LOCK | UPGRADED | (7 << 61))
    assert after[STATE_SLOT] & ANCHORED
    assert after[STATE_SLOT] & MODE_PQ >= before[STATE_SLOT] & MODE_PQ
    allowed = set(allowed_slots)
    committed = [write for write in result.writes if write.address == account and not write.reverted]
    assert {write.slot for write in committed} == allowed
    for slot in before.keys() | after.keys():
        if slot not in allowed:
            assert before.get(slot, 0) == after.get(slot, 0)


def assert_curve_commitment(result: Any, cfg: Config, account: bytes) -> None:
    """Enforce the curve commitment invariant only while the account remains in curve mode."""
    st = result.world.accounts[account].storage[STATE_SLOT]
    if st & MODE_PQ:
        return
    assert st & ROTATED
    assert st >> 64 == int.from_bytes(cfg.c, "big") >> 64
