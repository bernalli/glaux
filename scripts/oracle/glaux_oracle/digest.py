"""Signed digests of every family (spec §5.7), the readable kind-4 EIP-712 structs and the v0.7 userOp hash.

Every signed digest is `d = keccak256(0x19 ‖ 0x00 ‖ account ‖ structHash)` (EIP-191
version 0). Each struct hash is `keccak256(abi.encode(TYPEHASH, field, ...))`, one
32-byte word per field: unsigned integers big-endian, addresses left-padded.

Kinds 1 to 3 sign such a digest. A kind-4 key signs EIP-712 typed data instead,
`keccak256(0x1901 ‖ domainSeparator(account) ‖ structHash)`, where the struct is readable:
its members are the fields of the operation, never an opaque digest of them.

- birth seat: `GlauxBirth(config, index, subject)`;
- candidate of a configuration change (ops 1 and 2): `GlauxConfig(updateNonce, op, index, subject, newSalt)`;
- voter of a configuration change (ops 1 to 3): `GlauxConfigVote`, the same fields, then the voter's seat;
- voter of INIT_RESERVE (op 4): `GlauxReserveConfigVote(updateNonce, oldPqRoot, newPqEpoch, newKeyIds, newSalt,
  voterIndex, voterSlotHash)`;
- voter of a spend, a userOp and a message: `GlauxSpendVote`, `GlauxUserOpVote`, `GlauxMessageVote`, the fields of
  the operation struct, then the voter's seat.

A `Ballot` carries both forms of one operation put to the curve quorum, so a caller verifies every voter
through one path and cannot pair a kind with the wrong form.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from eth_utils import keccak

from . import consts
from .encoding import Call, Calls
from .errors import require_bytes, require_int

_EIP191_VERSION_0 = b"\x19\x00"
_EIP712_PREFIX = b"\x19\x01"


def _uint_word(name: str, value: int, bits: int) -> bytes:
    """ABI word of a uintN value; out-of-range values are a usage error."""
    require_int(name, value, bits)
    return value.to_bytes(consts.WORD_LENGTH, "big")


def _address_word(name: str, value: bytes) -> bytes:
    """ABI word of an address: twelve zero bytes and the twenty address bytes."""
    require_bytes(name, value, consts.ADDRESS_LENGTH)
    return bytes(consts.WORD_LENGTH - consts.ADDRESS_LENGTH) + value


def _word(name: str, value: bytes) -> bytes:
    """ABI word of a bytes32 value."""
    return require_bytes(name, value, consts.WORD_LENGTH)


def wrap(account: bytes, struct_hash: bytes) -> bytes:
    """`keccak256(0x19 ‖ 0x00 ‖ account ‖ structHash)`."""
    require_bytes("account", account, consts.ADDRESS_LENGTH)
    _word("struct_hash", struct_hash)
    return keccak(_EIP191_VERSION_0 + account + struct_hash)


# ---------------------------------------------------------------------------
# Curve quorum votes.
# ---------------------------------------------------------------------------


def _voter_words(voter_index: int, voter_slot_hash: bytes) -> bytes:
    """The last two members of every vote struct: `uint8 voterIndex`, `bytes32 voterSlotHash`."""
    return _uint_word("voter_index", voter_index, 8) + _word("voter_slot_hash", voter_slot_hash)


def vote_digest(account: bytes, op_digest: bytes, index: int, slot_hash: bytes) -> bytes:
    """Bind a current curve signature of kinds 1 to 3 to its absolute slot in the operation opening."""
    struct_hash = keccak(consts.VOTE_TYPEHASH + _word("op_digest", op_digest) + _voter_words(index, slot_hash))
    return wrap(account, struct_hash)


def eip712_domain_separator(account: bytes) -> bytes:
    """`keccak256(abi.encode(EIP712Domain typehash, keccak("Glaux"), keccak("1"), account))`."""
    return keccak(
        consts.EIP712_DOMAIN_TYPEHASH
        + keccak(text=consts.EIP712_NAME)
        + keccak(text=consts.EIP712_VERSION)
        + _address_word("account", account)
    )


def eip712_typed_digest(account: bytes, struct_hash: bytes) -> bytes:
    """`keccak256(0x1901 ‖ domainSeparator(account) ‖ structHash)`: what a kind-4 key signs.

    `struct_hash` is the hash of one of the readable structs of this module. The domain has no chainId: the
    structs that must not travel between networks carry `chainId` as a member.
    """
    return keccak(_EIP712_PREFIX + eip712_domain_separator(account) + _word("struct_hash", struct_hash))


def signed_word(kind: int, d: bytes, struct_hash: bytes) -> bytes:
    """The word `signatures.verify` receives for a key of `kind`.

    Kinds 1 to 3 sign the account digest `d`; kind 4 signs the readable struct whose hash is `struct_hash`,
    which the dispatcher places under the EIP-712 domain of the account.
    """
    require_int("kind", kind)
    _word("d", d)
    _word("struct_hash", struct_hash)
    return struct_hash if kind == consts.KIND_SECP256K1_EIP712 else d


@dataclass(frozen=True, slots=True)
class Ballot:
    """An operation put to the curve quorum, in the two forms its voters sign.

    `d` is the account digest of the operation: the subject of the `GlauxVote` of kinds 1 to 3, and the topic
    of `Executed` for a spend. `vote_typehash` and `vote_fields` are the readable vote struct of a kind-4 voter
    without its last two members: the ABI words of the operation fields, to which each voter appends its own
    `voterIndex` and `voterSlotHash`.
    """

    d: bytes
    vote_typehash: bytes
    vote_fields: bytes

    def __post_init__(self) -> None:
        """Check the widths: one word per digest and typehash, whole words of fields."""
        _word("d", self.d)
        _word("vote_typehash", self.vote_typehash)
        require_bytes("vote_fields", self.vote_fields)
        if not self.vote_fields or len(self.vote_fields) % consts.WORD_LENGTH:
            raise ValueError("vote_fields must be a positive number of 32-byte words")

    def vote_struct_hash(self, voter_index: int, voter_slot_hash: bytes) -> bytes:
        """Hash of the readable vote struct of the voter at `voter_index`."""
        return keccak(self.vote_typehash + self.vote_fields + _voter_words(voter_index, voter_slot_hash))

    def vote_typed_digest(self, account: bytes, voter_index: int, voter_slot_hash: bytes) -> bytes:
        """The EIP-712 digest a kind-4 voter at `voter_index` signs."""
        return eip712_typed_digest(account, self.vote_struct_hash(voter_index, voter_slot_hash))

    def signed_word(self, account: bytes, kind: int, voter_index: int, voter_slot_hash: bytes) -> bytes:
        """The word `signatures.verify` receives for the voter of `kind` at `voter_index`."""
        return signed_word(
            kind,
            vote_digest(account, self.d, voter_index, voter_slot_hash),
            self.vote_struct_hash(voter_index, voter_slot_hash),
        )


# ---------------------------------------------------------------------------
# Calls.
# ---------------------------------------------------------------------------


def call_hash(call: Call) -> bytes:
    """`keccak256(abi.encode(CALL_TYPEHASH, to, value, minCallGas, keccak256(data)))`."""
    if type(call) is not Call:
        raise TypeError(f"call must be a Call, not {type(call).__name__}")
    return keccak(
        consts.CALL_TYPEHASH
        + _address_word("to", call.to)
        + _uint_word("value", call.value, consts.UINT256_BITS)
        + _uint_word("minCallGas", call.min_call_gas, 32)
        + keccak(call.data)
    )


def calls_hash(calls: Calls) -> bytes:
    """`keccak256(callHash_0 ‖ … ‖ callHash_{count-1})`; `keccak256(b"")` for no calls."""
    if type(calls) is not Calls:
        raise TypeError(f"calls must be a Calls, not {type(calls).__name__}")
    return keccak(b"".join(call_hash(call) for call in calls.calls))


# ---------------------------------------------------------------------------
# Struct hashes and digests.
# ---------------------------------------------------------------------------


def _spend_words(chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """`chainId, uint64 nonce, uint40 validUntil, callsHash`: the fields of `GlauxSpend` and `GlauxSpendVote`."""
    return (
        _uint_word("chain_id", chain_id, 256)
        + _uint_word("nonce", nonce, 64)
        + _uint_word("valid_until", valid_until, 40)
        + _word("calls_hash", calls_hash_value)
    )


def spend_struct_hash(chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """Struct hash of a curve spend: `(SPEND_TYPEHASH, chainId, uint64 nonce, uint40 validUntil, callsHash)`."""
    return keccak(consts.SPEND_TYPEHASH + _spend_words(chain_id, nonce, valid_until, calls_hash_value))


def spend_digest(account: bytes, chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """Account digest of a native spend: the subject of the votes of kinds 1 to 3."""
    return wrap(account, spend_struct_hash(chain_id, nonce, valid_until, calls_hash_value))


def spend_vote_struct_hash(
    chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes, voter_index: int, voter_slot_hash: bytes
) -> bytes:
    """Struct hash of `GlauxSpendVote`: the fields of the spend, then the seat of the kind-4 voter."""
    return keccak(
        consts.SPEND_VOTE_TYPEHASH
        + _spend_words(chain_id, nonce, valid_until, calls_hash_value)
        + _voter_words(voter_index, voter_slot_hash)
    )


def spend_ballot(account: bytes, chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> Ballot:
    """A native spend put to the curve quorum."""
    return Ballot(
        spend_digest(account, chain_id, nonce, valid_until, calls_hash_value),
        consts.SPEND_VOTE_TYPEHASH,
        _spend_words(chain_id, nonce, valid_until, calls_hash_value),
    )


def _userop_words(user_op_hash: bytes, valid_until: int) -> bytes:
    """`userOpHash, uint40 validUntil`: the fields of `GlauxUserOp` and `GlauxUserOpVote`."""
    return _word("user_op_hash", user_op_hash) + _uint_word("valid_until", valid_until, 40)


def userop_struct_hash(user_op_hash: bytes, valid_until: int) -> bytes:
    """Struct hash of a userOp authorisation: `(USEROP_TYPEHASH, userOpHash, uint40 validUntil)`."""
    return keccak(consts.USEROP_TYPEHASH + _userop_words(user_op_hash, valid_until))


def userop_digest(account: bytes, user_op_hash: bytes, valid_until: int) -> bytes:
    """Account digest of an ERC-4337 userOp: the subject of the votes of kinds 1 to 3."""
    return wrap(account, userop_struct_hash(user_op_hash, valid_until))


def userop_vote_struct_hash(user_op_hash: bytes, valid_until: int, voter_index: int, voter_slot_hash: bytes) -> bytes:
    """Struct hash of `GlauxUserOpVote`: the fields of the userOp, then the seat of the kind-4 voter."""
    return keccak(
        consts.USEROP_VOTE_TYPEHASH
        + _userop_words(user_op_hash, valid_until)
        + _voter_words(voter_index, voter_slot_hash)
    )


def userop_ballot(account: bytes, user_op_hash: bytes, valid_until: int) -> Ballot:
    """An ERC-4337 userOp put to the curve quorum."""
    return Ballot(
        userop_digest(account, user_op_hash, valid_until),
        consts.USEROP_VOTE_TYPEHASH,
        _userop_words(user_op_hash, valid_until),
    )


def _message_words(chain_id: int, hash_value: bytes, valid_until: int) -> bytes:
    """`chainId, hash, uint40 validUntil`: the fields of `GlauxMessage` and `GlauxMessageVote`."""
    return (
        _uint_word("chain_id", chain_id, 256)
        + _word("hash", hash_value)
        + _uint_word("valid_until", valid_until, 40)
    )


def message_struct_hash(chain_id: int, hash_value: bytes, valid_until: int) -> bytes:
    """Struct hash of an ERC-1271 message: `(MESSAGE_TYPEHASH, chainId, hash, uint40 validUntil)`."""
    return keccak(consts.MESSAGE_TYPEHASH + _message_words(chain_id, hash_value, valid_until))


def message_digest(account: bytes, chain_id: int, hash_value: bytes, valid_until: int) -> bytes:
    """Account digest of an ERC-1271 message: the subject of the votes of kinds 1 to 3."""
    return wrap(account, message_struct_hash(chain_id, hash_value, valid_until))


def message_vote_struct_hash(
    chain_id: int, hash_value: bytes, valid_until: int, voter_index: int, voter_slot_hash: bytes
) -> bytes:
    """Struct hash of `GlauxMessageVote`: the fields of the message, then the seat of the kind-4 voter."""
    return keccak(
        consts.MESSAGE_VOTE_TYPEHASH
        + _message_words(chain_id, hash_value, valid_until)
        + _voter_words(voter_index, voter_slot_hash)
    )


def message_ballot(account: bytes, chain_id: int, hash_value: bytes, valid_until: int) -> Ballot:
    """An ERC-1271 message put to the curve quorum."""
    return Ballot(
        message_digest(account, chain_id, hash_value, valid_until),
        consts.MESSAGE_VOTE_TYPEHASH,
        _message_words(chain_id, hash_value, valid_until),
    )


def _config_words(update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """`uint16 updateNonce, uint8 op, uint8 index, subject, newSalt`: the fields of `GlauxConfig` and its vote."""
    return (
        _uint_word("update_nonce", update_nonce, 16)
        + _uint_word("op", op, 8)
        + _uint_word("index", index, 8)
        + _word("subject", subject)
        + _word("new_salt", new_salt)
    )


def config_struct_hash(update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """Struct hash of a configuration change: `(CONFIG_TYPEHASH, uint16, uint8 op, uint8 index, subject, newSalt)`.

    It is also the readable struct a kind-4 candidate signs as its proof of possession (ops 1 and 2).
    """
    return keccak(consts.CONFIG_TYPEHASH + _config_words(update_nonce, op, index, subject, new_salt))


def config_digest(account: bytes, update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """Account digest of a configuration change: the subject of the votes of kinds 1 to 3, and of their possession."""
    return wrap(account, config_struct_hash(update_nonce, op, index, subject, new_salt))


def config_vote_struct_hash(
    update_nonce: int,
    op: int,
    index: int,
    subject: bytes,
    new_salt: bytes,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Struct hash of `GlauxConfigVote` (ops 1 to 3): the fields of the change, then the seat of the kind-4 voter."""
    return keccak(
        consts.CONFIG_VOTE_TYPEHASH
        + _config_words(update_nonce, op, index, subject, new_salt)
        + _voter_words(voter_index, voter_slot_hash)
    )


def config_ballot(account: bytes, update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> Ballot:
    """A REPLACE, ADD or REMOVE put to the curve quorum; INIT_RESERVE has its own ballot."""
    if op == consts.OP_SET_MODULE:
        raise ValueError("SET_MODULE is voted with module_config_ballot")
    if op == consts.OP_INIT_RESERVE:
        raise ValueError("INIT_RESERVE is voted with reserve_config_ballot")
    return Ballot(
        config_digest(account, update_nonce, op, index, subject, new_salt),
        consts.CONFIG_VOTE_TYPEHASH,
        _config_words(update_nonce, op, index, subject, new_salt),
    )


def module_config_ballot(
    account: bytes, update_nonce: int, module: bytes, code_hash: bytes, init_policy_hash: bytes, new_salt: bytes
) -> Ballot:
    """The ordinary configuration digest and the readable kind-4 module vote."""
    fields = (
        _uint_word("update_nonce", update_nonce, 16) + _address_word("module", module)
        + _word("code_hash", code_hash) + _word("init_policy_hash", init_policy_hash) + _word("new_salt", new_salt)
    )
    subject = keccak(module + code_hash + init_policy_hash)
    d = config_digest(account, update_nonce, consts.OP_SET_MODULE, 0, subject, new_salt)
    return Ballot(d, consts.MODULE_CONFIG_VOTE_TYPEHASH, fields)


def key_ids_hash(key_ids: Sequence[bytes]) -> bytes:
    """EIP-712 `encodeData` of a `bytes32[4]`: the keccak256 of its four words, concatenated."""
    if len(key_ids) != consts.PQ_SLOTS:
        raise ValueError(f"key_ids must hold {consts.PQ_SLOTS} words, got {len(key_ids)}")
    return keccak(b"".join(_word(f"key_ids[{position}]", key_id) for position, key_id in enumerate(key_ids)))


def _reserve_config_words(
    update_nonce: int, old_pq_root: bytes, new_pq_epoch: int, new_key_ids: Sequence[bytes], new_salt: bytes
) -> bytes:
    """`uint16 updateNonce, oldPqRoot, uint32 newPqEpoch, keccak256(newKeyIds), newSalt`."""
    return (
        _uint_word("update_nonce", update_nonce, 16)
        + _word("old_pq_root", old_pq_root)
        + _uint_word("new_pq_epoch", new_pq_epoch, 32)
        + key_ids_hash(new_key_ids)
        + _word("new_salt", new_salt)
    )


def reserve_config_vote_struct_hash(
    update_nonce: int,
    old_pq_root: bytes,
    new_pq_epoch: int,
    new_key_ids: Sequence[bytes],
    new_salt: bytes,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Struct hash of `GlauxReserveConfigVote` (op 4): the reserve a kind-4 voter installs, then its seat.

    `old_pq_root` is the root the account holds before the block; the epoch and the four key ids are the new
    vector itself, so the wallet displays what the root of the generic change would only commit to.
    """
    return keccak(
        consts.RESERVE_CONFIG_VOTE_TYPEHASH
        + _reserve_config_words(update_nonce, old_pq_root, new_pq_epoch, new_key_ids, new_salt)
        + _voter_words(voter_index, voter_slot_hash)
    )


def reserve_config_ballot(
    account: bytes,
    update_nonce: int,
    old_pq_root: bytes,
    new_pq_epoch: int,
    new_key_ids: Sequence[bytes],
    new_pq_root: bytes,
    new_salt: bytes,
) -> Ballot:
    """An INIT_RESERVE put to the curve quorum.

    Kinds 1 to 3 vote on the configuration digest of op 4, index 0, whose subject is `new_pq_root`, the root of
    `(new_pq_epoch, new_key_ids)`; the reserve proofs bind that same digest. A kind-4 voter signs the vector.
    """
    return Ballot(
        config_digest(account, update_nonce, consts.OP_INIT_RESERVE, 0, new_pq_root, new_salt),
        consts.RESERVE_CONFIG_VOTE_TYPEHASH,
        _reserve_config_words(update_nonce, old_pq_root, new_pq_epoch, new_key_ids, new_salt),
    )


def pqcert_struct_hash(old_root: bytes, new_root: bytes) -> bytes:
    """Struct hash of a PQ certificate: `(PQCERT_TYPEHASH, oldPqRoot, newPqRoot)`."""
    return keccak(consts.PQCERT_TYPEHASH + _word("old_root", old_root) + _word("new_root", new_root))


def pqcert_digest(account: bytes, old_root: bytes, new_root: bytes) -> bytes:
    """Digest signed by two PQ keys for a certificate."""
    return wrap(account, pqcert_struct_hash(old_root, new_root))


def _module_policy_word(policy: bytes, v04: bool) -> bytes:
    if v04:
        if policy != consts.ZERO_WORD:
            raise ValueError("the historical module record cannot bind a policy")
        return b""
    return _word("init_policy_hash", policy)


def migra_struct_hash(
    pq_root: bytes, module: bytes, module_code_hash: bytes,
    init_policy_hash: bytes = consts.ZERO_WORD, *, v04: bool = False,
) -> bytes:
    """Struct hash of MIGRA: `(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash)`."""
    return keccak(
        (consts.V04_MIGRA_TYPEHASH if v04 else consts.MIGRA_TYPEHASH)
        + _word("pq_root", pq_root)
        + _address_word("module", module)
        + _word("module_code_hash", module_code_hash)
        + _module_policy_word(init_policy_hash, v04)
    )


def migra_digest(
    account: bytes, pq_root: bytes, module: bytes, module_code_hash: bytes,
    init_policy_hash: bytes = consts.ZERO_WORD, *, v04: bool = False,
) -> bytes:
    """Digest signed by two PQ keys for MIGRA."""
    return wrap(account, migra_struct_hash(pq_root, module, module_code_hash, init_policy_hash, v04=v04))


def pqspend_struct_hash(pq_root: bytes, chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """Struct hash of a PQ spend: `(PQSPEND_TYPEHASH, pqRoot, chainId, uint64 nonce, uint40 validUntil, callsHash)`."""
    return keccak(
        consts.PQSPEND_TYPEHASH
        + _word("pq_root", pq_root)
        + _uint_word("chain_id", chain_id, 256)
        + _uint_word("nonce", nonce, 64)
        + _uint_word("valid_until", valid_until, 40)
        + _word("calls_hash", calls_hash_value)
    )


def pqspend_digest(
    account: bytes, pq_root: bytes, chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes
) -> bytes:
    """Digest signed by two PQ keys for a PQ spend; `pq_root` is the current anchored root."""
    return wrap(account, pqspend_struct_hash(pq_root, chain_id, nonce, valid_until, calls_hash_value))


def upgrade_digest(
    clone: bytes, destination: bytes, code_hash: bytes, n: int, valid_until: int, pq_root: bytes
) -> bytes:
    """The chain-independent PQ upgrade authorization (GlauxDigest.upgradeDigestFor)."""
    return wrap(
        clone,
        keccak(
            consts.UPGRADE_TYPEHASH
            + _address_word("destination", destination)
            + _word("code_hash", code_hash)
            + _uint_word("n", n, 32)
            + _uint_word("valid_until", valid_until, 40)
            + _word("pq_root", pq_root)
            + consts.ZERO_WORD
        ),
    )


def pqmodule_struct_hash(
    pq_root: bytes, module_epoch: int, module: bytes, module_code_hash: bytes,
    init_policy_hash: bytes = consts.ZERO_WORD, *, v04: bool = False,
) -> bytes:
    """Struct hash of a module change: `(PQMODULE_TYPEHASH, pqRoot, uint32 moduleEpoch, module, moduleCodeHash)`."""
    return keccak(
        (consts.V04_PQMODULE_TYPEHASH if v04 else consts.PQMODULE_TYPEHASH)
        + _word("pq_root", pq_root)
        + _uint_word("module_epoch", module_epoch, 32)
        + _address_word("module", module)
        + _word("module_code_hash", module_code_hash)
        + _module_policy_word(init_policy_hash, v04)
    )


def pqmodule_digest(
    account: bytes, pq_root: bytes, module_epoch: int, module: bytes, module_code_hash: bytes,
    init_policy_hash: bytes = consts.ZERO_WORD, *, v04: bool = False,
) -> bytes:
    """Digest signed by two PQ keys for a module change."""
    struct = pqmodule_struct_hash(pq_root, module_epoch, module, module_code_hash, init_policy_hash, v04=v04)
    return wrap(account, struct)


# ---------------------------------------------------------------------------
# Birth.
# ---------------------------------------------------------------------------


def birth_struct_hash(c: bytes, index: int, subject: bytes) -> bytes:
    """`keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, subject))` (spec §5.7, family Birth).

    It is also the readable struct a kind-4 birth seat signs.
    """
    return keccak(consts.BIRTH_TYPEHASH + _word("c", c) + _uint_word("index", index, 8) + _word("subject", subject))


def birth_digest(account: bytes, c: bytes, index: int, subject: bytes) -> tuple[bytes, bytes]:
    """`(structHash, wrap(account, structHash))` of the Birth family: no chainId, no expiry.

    A seat of kinds 1 to 3 signs the wrapped digest; a kind-4 seat signs the struct under the EIP-712 domain.
    """
    struct_hash = birth_struct_hash(c, index, subject)
    return struct_hash, wrap(account, struct_hash)


# ---------------------------------------------------------------------------
# ERC-4337 v0.7 userOp hash.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PackedUserOperation:
    """The v0.7 `PackedUserOperation`, field by field."""

    sender: bytes
    nonce: int
    init_code: bytes
    call_data: bytes
    account_gas_limits: bytes
    pre_verification_gas: int
    gas_fees: bytes
    paymaster_and_data: bytes
    signature: bytes

    def __post_init__(self) -> None:
        """Check the field types and the fixed widths."""
        require_bytes("sender", self.sender, consts.ADDRESS_LENGTH)
        require_int("nonce", self.nonce, 256)
        require_bytes("init_code", self.init_code)
        require_bytes("call_data", self.call_data)
        require_bytes("account_gas_limits", self.account_gas_limits, consts.WORD_LENGTH)
        require_int("pre_verification_gas", self.pre_verification_gas, 256)
        require_bytes("gas_fees", self.gas_fees, consts.WORD_LENGTH)
        require_bytes("paymaster_and_data", self.paymaster_and_data)
        require_bytes("signature", self.signature)


def packed_user_op_hash(user_op: PackedUserOperation) -> bytes:
    """`UserOperationLib.hash`: keccak256 of the ABI encoding of the op with its byte fields hashed."""
    if type(user_op) is not PackedUserOperation:
        raise TypeError(f"user_op must be a PackedUserOperation, not {type(user_op).__name__}")
    return keccak(
        _address_word("sender", user_op.sender)
        + _uint_word("nonce", user_op.nonce, 256)
        + keccak(user_op.init_code)
        + keccak(user_op.call_data)
        + user_op.account_gas_limits
        + _uint_word("pre_verification_gas", user_op.pre_verification_gas, 256)
        + user_op.gas_fees
        + keccak(user_op.paymaster_and_data)
    )


def user_op_hash(user_op: PackedUserOperation, chain_id: int, entrypoint: bytes = consts.ENTRYPOINT) -> bytes:
    """`EntryPoint.getUserOpHash`: `keccak256(abi.encode(hash(op), entrypoint, chainId))`."""
    return keccak(
        packed_user_op_hash(user_op) + _address_word("entrypoint", entrypoint) + _uint_word("chain_id", chain_id, 256)
    )
