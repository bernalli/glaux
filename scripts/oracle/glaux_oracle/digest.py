"""Signed digests of every family (spec §5.7), the kind-4 EIP-712 envelope and the v0.7 userOp hash.

Every signed digest is `d = keccak256(0x19 ‖ 0x00 ‖ account ‖ structHash)` (EIP-191
version 0). Each struct hash is `keccak256(abi.encode(TYPEHASH, field, ...))`, one
32-byte word per field: unsigned integers big-endian, addresses left-padded.
"""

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


def vote_digest(account: bytes, op_digest: bytes, index: int, slot_hash: bytes) -> bytes:
    """Bind a current curve signature to its absolute slot in the operation opening."""
    struct_hash = keccak(
        consts.VOTE_TYPEHASH
        + _word("op_digest", op_digest)
        + _uint_word("index", index, 8)
        + _word("slot_hash", slot_hash)
    )
    return wrap(account, struct_hash)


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


def spend_struct_hash(chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """Struct hash of a curve spend: `(SPEND_TYPEHASH, chainId, uint64 nonce, uint40 validUntil, callsHash)`."""
    return keccak(
        consts.SPEND_TYPEHASH
        + _uint_word("chain_id", chain_id, 256)
        + _uint_word("nonce", nonce, 64)
        + _uint_word("valid_until", valid_until, 40)
        + _word("calls_hash", calls_hash_value)
    )


def spend_digest(account: bytes, chain_id: int, nonce: int, valid_until: int, calls_hash_value: bytes) -> bytes:
    """Digest signed by two curve keys for a native spend."""
    return wrap(account, spend_struct_hash(chain_id, nonce, valid_until, calls_hash_value))


def userop_struct_hash(user_op_hash: bytes, valid_until: int) -> bytes:
    """Struct hash of a userOp authorisation: `(USEROP_TYPEHASH, userOpHash, uint40 validUntil)`."""
    return keccak(
        consts.USEROP_TYPEHASH + _word("user_op_hash", user_op_hash) + _uint_word("valid_until", valid_until, 40)
    )


def userop_digest(account: bytes, user_op_hash: bytes, valid_until: int) -> bytes:
    """Digest signed by two curve keys for an ERC-4337 userOp."""
    return wrap(account, userop_struct_hash(user_op_hash, valid_until))


def message_struct_hash(chain_id: int, hash_value: bytes, valid_until: int) -> bytes:
    """Struct hash of an ERC-1271 message: `(MESSAGE_TYPEHASH, chainId, hash, uint40 validUntil)`."""
    return keccak(
        consts.MESSAGE_TYPEHASH
        + _uint_word("chain_id", chain_id, 256)
        + _word("hash", hash_value)
        + _uint_word("valid_until", valid_until, 40)
    )


def message_digest(account: bytes, chain_id: int, hash_value: bytes, valid_until: int) -> bytes:
    """Digest signed by two curve keys for an ERC-1271 message."""
    return wrap(account, message_struct_hash(chain_id, hash_value, valid_until))


def config_struct_hash(update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """Struct hash of a configuration change: `(CONFIG_TYPEHASH, uint16, uint8 op, uint8 index, subject, newSalt)`."""
    return keccak(
        consts.CONFIG_TYPEHASH
        + _uint_word("update_nonce", update_nonce, 16)
        + _uint_word("op", op, 8)
        + _uint_word("index", index, 8)
        + _word("subject", subject)
        + _word("new_salt", new_salt)
    )


def config_digest(account: bytes, update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """Digest signed by two curve keys (and the possession proof) for a configuration change."""
    return wrap(account, config_struct_hash(update_nonce, op, index, subject, new_salt))


def pqcert_struct_hash(old_root: bytes, new_root: bytes) -> bytes:
    """Struct hash of a PQ certificate: `(PQCERT_TYPEHASH, oldPqRoot, newPqRoot)`."""
    return keccak(consts.PQCERT_TYPEHASH + _word("old_root", old_root) + _word("new_root", new_root))


def pqcert_digest(account: bytes, old_root: bytes, new_root: bytes) -> bytes:
    """Digest signed by two PQ keys for a certificate."""
    return wrap(account, pqcert_struct_hash(old_root, new_root))


def migra_struct_hash(pq_root: bytes, module: bytes, module_code_hash: bytes) -> bytes:
    """Struct hash of MIGRA: `(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash)`."""
    return keccak(
        consts.MIGRA_TYPEHASH
        + _word("pq_root", pq_root)
        + _address_word("module", module)
        + _word("module_code_hash", module_code_hash)
    )


def migra_digest(account: bytes, pq_root: bytes, module: bytes, module_code_hash: bytes) -> bytes:
    """Digest signed by two PQ keys for MIGRA."""
    return wrap(account, migra_struct_hash(pq_root, module, module_code_hash))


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


def upgrade_digest(account: bytes, target: bytes, code_hash: bytes, n: int, root: bytes, curve_config: bytes) -> bytes:
    """The account-bound authorization for replacing A (spec §5.7)."""
    type_hash = keccak(
        text="GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)"
    )
    return wrap(
        account,
        keccak(
            type_hash
            + _address_word("target", target)
            + _word("code_hash", code_hash)
            + _uint_word("n", n, 32)
            + _word("root", root)
            + _word("curve_config", curve_config)
        ),
    )


def pqmodule_struct_hash(pq_root: bytes, module_epoch: int, module: bytes, module_code_hash: bytes) -> bytes:
    """Struct hash of a module change: `(PQMODULE_TYPEHASH, pqRoot, uint32 moduleEpoch, module, moduleCodeHash)`."""
    return keccak(
        consts.PQMODULE_TYPEHASH
        + _word("pq_root", pq_root)
        + _uint_word("module_epoch", module_epoch, 32)
        + _address_word("module", module)
        + _word("module_code_hash", module_code_hash)
    )


def pqmodule_digest(account: bytes, pq_root: bytes, module_epoch: int, module: bytes, module_code_hash: bytes) -> bytes:
    """Digest signed by two PQ keys for a module change."""
    return wrap(account, pqmodule_struct_hash(pq_root, module_epoch, module, module_code_hash))


# ---------------------------------------------------------------------------
# Kind 4: EIP-712 envelope with a domain that has no chainId.
# ---------------------------------------------------------------------------


def birth_struct_hash(c: bytes, index: int, subject: bytes) -> bytes:
    """`keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, subject))` (spec §5.7, family Birth)."""
    return keccak(consts.BIRTH_TYPEHASH + _word("c", c) + _uint_word("index", index, 8) + _word("subject", subject))


def birth_digest(account: bytes, c: bytes, index: int, subject: bytes) -> tuple[bytes, bytes]:
    """`(structHash, wrap(account, structHash))` of the Birth family: no chainId, no expiry."""
    struct_hash = birth_struct_hash(c, index, subject)
    return struct_hash, wrap(account, struct_hash)


def eip712_domain_separator(account: bytes) -> bytes:
    """`keccak256(abi.encode(EIP712Domain typehash, keccak("Glaux"), keccak("1"), account))`."""
    return keccak(
        consts.EIP712_DOMAIN_TYPEHASH
        + keccak(text=consts.EIP712_NAME)
        + keccak(text=consts.EIP712_VERSION)
        + _address_word("account", account)
    )


def authorize_digest(account: bytes, d: bytes) -> bytes:
    """`keccak256(0x1901 ‖ domain ‖ keccak256(abi.encode(AUTHORIZE_TYPEHASH, d)))`: what a kind-4 key signs."""
    struct = keccak(consts.AUTHORIZE_TYPEHASH + _word("d", d))
    return keccak(_EIP712_PREFIX + eip712_domain_separator(account) + struct)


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
