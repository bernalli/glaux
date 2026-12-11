"""Closed constants of the account, each computed here from its normative string.

Nothing below is a pasted hash: every selector, typehash, slot and topic is the
keccak256 of the literal written next to it, so a reviewer checks the string,
not the digest. Integers are the bit positions, bounds and lengths of the
specification.
"""

from typing import Final

from eth_utils import keccak

from .errors import require_bytes, require_int

ADDRESS_LENGTH: Final = 20
WORD_LENGTH: Final = 32
SELECTOR_LENGTH: Final = 4


def _selector(text: str) -> bytes:
    """The first four bytes of keccak256 of an ASCII string."""
    return keccak(text=text)[:SELECTOR_LENGTH]


def _slot(name: str) -> int:
    """A storage slot `uint256(keccak256(name)) - 1`."""
    return int.from_bytes(keccak(text=name), "big") - 1


# ---------------------------------------------------------------------------
# Compact selectors: bytes4(keccak256(<string>)), in the order of the operation table.
# ---------------------------------------------------------------------------

SELECTOR_STRINGS: Final[tuple[tuple[str, str], ...]] = (
    ("SEL_SPEND", "glaux.spend"),
    ("SEL_UPDATE_SPEND", "glaux.updateAndSpend"),
    ("SEL_CONFIG", "glaux.config"),
    ("SEL_PQ_CERT", "glaux.pqCert"),
    ("SEL_MIGRA", "glaux.migra"),
    ("SEL_PQ_SPEND", "glaux.pqSpend"),
    ("SEL_PQ_MODULE", "glaux.pqSetModule"),
    ("SEL_PUBLISH", "glaux.publishConfig"),
    ("SEL_INIT", "glaux.initialize"),
    ("SEL_EXEC4337", "glaux.execute4337WithCallGas"),
    ("SEL_UPGRADE", "glaux.upgrade"),
)

SEL_SPEND: Final = _selector("glaux.spend")
SEL_UPDATE_SPEND: Final = _selector("glaux.updateAndSpend")
SEL_CONFIG: Final = _selector("glaux.config")
SEL_PQ_CERT: Final = _selector("glaux.pqCert")
SEL_MIGRA: Final = _selector("glaux.migra")
SEL_PQ_SPEND: Final = _selector("glaux.pqSpend")
SEL_PQ_MODULE: Final = _selector("glaux.pqSetModule")
SEL_PUBLISH: Final = _selector("glaux.publishConfig")
SEL_INIT: Final = _selector("glaux.initialize")
SEL_EXEC4337: Final = _selector("glaux.execute4337WithCallGas")

SEL_UPGRADE: Final = _selector("glaux.upgrade")
SEL_LAYOUT: Final = _selector("glauxCoreUpgradeLayout()")
CORE_LAYOUT: Final = keccak(text="glaux.coreUpgrade.layout.v1")
SEL_CHECK_UPGRADE: Final = _selector("checkUpgrade(uint256,bytes32,bytes32,bytes)")
SEL_CLASSIFY: Final = _selector("classify(uint256,bytes32,bytes32,bytes)")
RELAY_SIGNATURE_SELECTOR: Final = _selector("relaySignature(bytes,address)")

COMPACT_SELECTORS: Final = (
    SEL_SPEND,
    SEL_UPDATE_SPEND,
    SEL_CONFIG,
    SEL_PQ_CERT,
    SEL_MIGRA,
    SEL_PQ_SPEND,
    SEL_PQ_MODULE,
    SEL_PUBLISH,
    SEL_INIT,
    SEL_EXEC4337,
    SEL_UPGRADE,
)

#: Selector name by selector bytes, for compact operations handled by the base codec.
SELECTOR_NAMES: Final[dict[bytes, str]] = {_selector(text): name for name, text in SELECTOR_STRINGS}
#: Selector bytes by selector name, in table order.
SELECTORS_BY_NAME: Final[dict[str, bytes]] = {name: _selector(text) for name, text in SELECTOR_STRINGS}
#: The four selectors of the operations signed by the PQ reserve.
PQ_SELECTOR_NAMES: Final = ("SEL_PQ_CERT", "SEL_MIGRA", "SEL_PQ_SPEND", "SEL_PQ_MODULE")

# ---------------------------------------------------------------------------
# Typehashes of the signature domains.
# ---------------------------------------------------------------------------

UPGRADE_TYPEHASH: Final = keccak(
    text=(
        "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,"
        "bytes32 pqRoot,bytes32 curveConfig)"
    )
)
VOTE_TYPEHASH: Final = keccak(b"GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
SPEND_TYPEHASH: Final = keccak(text="GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
CALL_TYPEHASH: Final = keccak(text="GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
USEROP_TYPEHASH: Final = keccak(text="GlauxUserOp(bytes32 userOpHash,uint40 validUntil)")
MESSAGE_TYPEHASH: Final = keccak(text="GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)")
CONFIG_TYPEHASH: Final = keccak(
    text="GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)"
)
PQCERT_TYPEHASH: Final = keccak(text="GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)")
V04_MIGRA_TYPEHASH: Final = keccak(text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)")
V04_PQMODULE_TYPEHASH: Final = keccak(
    text="GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)"
)
MIGRA_TYPEHASH: Final = keccak(
    text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
)
PQSPEND_TYPEHASH: Final = keccak(
    text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
)
PQMODULE_TYPEHASH: Final = keccak(
    text="GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
)
BIRTH_TYPEHASH: Final = keccak(text="GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
BIRTHPQ_TYPEHASH: Final = keccak(text="GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
PQCERTKEY_TYPEHASH: Final = keccak(
    text="GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)"
)
PQRESERVEKEY_TYPEHASH: Final = keccak(
    text="GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
)
# Readable EIP-712 structs of kind 4. A kind-4 key signs typed data whose members a wallet displays: the birth
# seat signs `GlauxBirth`, the candidate of a configuration change signs `GlauxConfig`, and a voter signs the vote
# struct of the operation, which ends with its own seat (`voterIndex`, `voterSlotHash`). No struct wraps an opaque
# digest: the former blind envelope `GlauxAuthorize(bytes32 digest)` is not a signature domain of the account.
CONFIG_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
MODULE_CONFIG_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
RESERVE_CONFIG_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
SPEND_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
USEROP_VOTE_TYPEHASH: Final = keccak(
    text="GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
)
MESSAGE_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
EIP712_DOMAIN_TYPEHASH: Final = keccak(text="EIP712Domain(string name,string version,address verifyingContract)")
#: Name and version of the EIP-712 domain of kind 4 (no chainId, so one signature serves every network).
EIP712_NAME: Final = "Glaux"
EIP712_VERSION: Final = "1"

# ---------------------------------------------------------------------------
# Storage slots and tags.
# ---------------------------------------------------------------------------

STATE_SLOT: Final = _slot("glaux.account.state")
PQ_ROOT_SLOT: Final = _slot("glaux.account.pqRoot")
MODULE_SLOT: Final = _slot("glaux.account.module")
MODULE_HASH_SLOT: Final = _slot("glaux.account.moduleHash")
PQ_SCHEME_SLOT: Final = _slot("glaux.account.pqScheme")
PQ_SCHEME_HASH_SLOT: Final = _slot("glaux.account.pqSchemeHash")
INIT_POLICY_SLOT: Final = _slot("glaux.account.initPolicy")
PUBLISHED_SLOT: Final = _slot("glaux.account.published")

TAG_COMMIT: Final = 0x10
TAG_SALT: Final = 0x11
TAG_PQ: Final = 0x12

# ---------------------------------------------------------------------------
# State word layout.
# ---------------------------------------------------------------------------

NONCE_BITS: Final = 40
UPDATE_NONCE_SHIFT: Final = 40
UPDATE_NONCE_BITS: Final = 16
MODE_PQ: Final = 1 << 56
LOCK: Final = 1 << 57
ROTATED: Final = 1 << 58
UPGRADED: Final = 1 << 59
ANCHORED: Final = 1 << 60
RESERVED_SHIFT: Final = 61
RESERVED_MASK: Final = 7 << RESERVED_SHIFT
LOW64: Final = (1 << 64) - 1
COMMIT_SHIFT: Final = 64
MODULE_EPOCH_SHIFT: Final = 160
UINT256_BITS: Final = 256

MAX_NONCE: Final = (1 << NONCE_BITS) - 1
MAX_UPDATE_NONCE: Final = (1 << UPDATE_NONCE_BITS) - 1
EPOCH_MAX: Final = (1 << 32) - 1
MAX_PQ_EPOCH: Final = EPOCH_MAX
MAX_MODULE_EPOCH: Final = EPOCH_MAX
MAX_STEP_PQ: Final = 255

# ---------------------------------------------------------------------------
# Key kinds and configuration operations.
# ---------------------------------------------------------------------------

KIND_P256_RAW: Final = 1
KIND_P256_WEBAUTHN: Final = 2
KIND_SECP256K1_RAW: Final = 3
KIND_SECP256K1_EIP712: Final = 4
KINDS: Final = (KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712)
P256_KEY_LENGTH: Final = 64
SECP256K1_KEY_LENGTH: Final = ADDRESS_LENGTH

OP_REPLACE: Final = 1
OP_ADD: Final = 2
OP_REMOVE: Final = 3
OP_INIT_RESERVE: Final = 4
OP_SET_MODULE: Final = 5
OPS: Final = (OP_REPLACE, OP_ADD, OP_REMOVE, OP_INIT_RESERVE, OP_SET_MODULE)


def key_length(kind: int) -> int:
    """Length of the key material of a kind: 64 (P-256 point) for kinds 1-2, 20 (address) for kinds 3-4."""
    require_int("kind", kind)
    if kind in (KIND_P256_RAW, KIND_P256_WEBAUTHN):
        return P256_KEY_LENGTH
    if kind in (KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712):
        return SECP256K1_KEY_LENGTH
    raise ValueError(f"kind {kind} is not one of {KINDS}")


# ---------------------------------------------------------------------------
# Fixed lengths of the compact format.
# ---------------------------------------------------------------------------

VALID_UNTIL_LENGTH: Final = 5
SLH_PK_LEN: Final = 32
SLH_SIG_LEN: Final = 7856
PQ_SIG_LEN: Final = 1 + SLH_PK_LEN + SLH_SIG_LEN
PQ_PAIR_LEN: Final = 2 * PQ_SIG_LEN
PQ_SLOTS: Final = 4
#: PqOpening: pqEpoch(4) + 4 key ids.
PQ_OPENING_LEN: Final = 4 + PQ_SLOTS * WORD_LENGTH
UPGRADE_BODY_AT: Final = SELECTOR_LENGTH + 1
UPGRADE_PREFIX_LEN: Final = UPGRADE_BODY_AT + 4 + VALID_UNTIL_LENGTH
UPGRADE_LEN: Final = UPGRADE_PREFIX_LEN + ADDRESS_LENGTH + WORD_LENGTH + PQ_OPENING_LEN + PQ_PAIR_LEN
#: HashOpening: n(1) + n slot hashes + pqEpoch(4) + 4 key ids + salt(32).
HASH_OPENING_LEN_3: Final = 1 + 3 * WORD_LENGTH + 4 + PQ_SLOTS * WORD_LENGTH + WORD_LENGTH
HASH_OPENING_LEN_4: Final = 1 + 4 * WORD_LENGTH + 4 + PQ_SLOTS * WORD_LENGTH + WORD_LENGTH
#: Head of the Entry calldata: c(32) + birthLen(2).
ENTRY_HEAD_LEN: Final = WORD_LENGTH + 2
#: One proof of a PQ proof list: index(1) + pk(32) + sig(7856).
PQ_PROOF_LEN: Final = PQ_SIG_LEN
MIN_AD_LEN: Final = 37
MAX_AD_LEN: Final = 255
MAX_CLIENT_DATA_JSON_LEN: Final = 2048
MAX_VLEN: Final = 32
MAX_CALLS: Final = 255
MAX_DLEN: Final = (1 << 24) - 1
MAX_UPDATE_BLOCKS: Final = 255
CLIENT_DATA_PREFIX: Final = b'{"type":"webauthn.get","challenge":"'
#: Base64url without padding of a 32-byte digest.
CHALLENGE_LENGTH: Final = 43
CLIENT_DATA_SUFFIX_OPEN: Final = b'",'
CLIENT_DATA_SUFFIX_CLOSE: Final = b"}"
CLIENT_DATA_OVERHEAD: Final = (
    len(CLIENT_DATA_PREFIX) + CHALLENGE_LENGTH + len(CLIENT_DATA_SUFFIX_OPEN) + len(CLIENT_DATA_SUFFIX_CLOSE)
)
MAX_CF_LEN: Final = MAX_CLIENT_DATA_JSON_LEN - CLIENT_DATA_OVERHEAD
#: WebAuthn flags that every assertion must carry: UP (0x01) and UV (0x04).
WEBAUTHN_REQUIRED_FLAGS: Final = 0x05
#: Offset of the flags byte inside authenticatorData (after the 32-byte rpIdHash).
WEBAUTHN_FLAGS_OFFSET: Final = 32


def _check_lengths() -> None:
    """Cross-check the derived lengths against the literals of the specification."""
    literals = {
        "UPGRADE_LEN": (UPGRADE_LEN, 15_976),
        "PQ_SIG_LEN": (PQ_SIG_LEN, 7889),
        "PQ_PAIR_LEN": (PQ_PAIR_LEN, 15778),
        "HASH_OPENING_LEN_3": (HASH_OPENING_LEN_3, 261),
        "HASH_OPENING_LEN_4": (HASH_OPENING_LEN_4, 293),
        "ENTRY_HEAD_LEN": (ENTRY_HEAD_LEN, 34),
        "PQ_PROOF_LEN": (PQ_PROOF_LEN, 7889),
        "PQ_OPENING_LEN": (PQ_OPENING_LEN, 132),
        "MAX_CF_LEN": (MAX_CF_LEN, 1966),
        "CLIENT_DATA_PREFIX": (len(CLIENT_DATA_PREFIX), 36),
    }
    for name, (derived, literal) in literals.items():
        if derived != literal:
            raise RuntimeError(f"{name}: derived {derived} differs from the specification literal {literal}")


_check_lengths()

# ---------------------------------------------------------------------------
# Addresses.
# ---------------------------------------------------------------------------

ENTRYPOINT: Final = bytes.fromhex("0000000071727De22E5E9d8BAf0edAc6f37da032")
NICK: Final = bytes.fromhex("4e59b44847b379578588920cA78FbF26c0B4956C")
ZERO_ADDRESS: Final = bytes(ADDRESS_LENGTH)
ZERO_WORD: Final = bytes(WORD_LENGTH)
EMPTY_CODE_HASH: Final = keccak(b"")

_RLP_SHORT_STRING: Final = 0x80
_RLP_SHORT_LIST: Final = 0xC0
_RLP_SHORT_LIMIT: Final = 55


def _rlp_bytes(value: bytes) -> bytes:
    """RLP of a byte string shorter than 56 bytes (the only lengths CREATE needs)."""
    if len(value) == 1 and value[0] < _RLP_SHORT_STRING:
        return value
    if len(value) > _RLP_SHORT_LIMIT:
        raise ValueError("long RLP strings are not needed here")
    return bytes([_RLP_SHORT_STRING + len(value)]) + value


def create_address(sender: bytes, nonce: int) -> bytes:
    """Address created by `sender` with CREATE at account nonce `nonce`: keccak256(rlp([sender, nonce]))[12:]."""
    require_bytes("sender", sender, ADDRESS_LENGTH)
    if type(nonce) is not int:
        raise TypeError(f"nonce must be int, not {type(nonce).__name__}")
    if not 0 <= nonce < 1 << 64:
        raise ValueError(f"nonce must be a uint64, got {nonce}")
    encoded_nonce = _rlp_bytes(nonce.to_bytes((nonce.bit_length() + 7) // 8, "big"))
    payload = _rlp_bytes(sender) + encoded_nonce
    if len(payload) > _RLP_SHORT_LIMIT:
        raise ValueError("long RLP lists are not needed here")
    return keccak(bytes([_RLP_SHORT_LIST + len(payload)]) + payload)[WORD_LENGTH - ADDRESS_LENGTH :]


#: The EntryPoint v0.7 constructor creates its SenderCreator first, at nonce 1.
SENDER_CREATOR: Final = create_address(ENTRYPOINT, 1)

# ---------------------------------------------------------------------------
# Receiver hooks and interfaces (4-byte values).
# ---------------------------------------------------------------------------

HOOK_721: Final = bytes.fromhex("150b7a02")
HOOK_1155: Final = bytes.fromhex("f23a6e61")
HOOK_1155_BATCH: Final = bytes.fromhex("bc197c81")
TOKENS_RECEIVED: Final = bytes.fromhex("0023de29")
IFACE_165: Final = bytes.fromhex("01ffc9a7")
IFACE_721R: Final = bytes.fromhex("150b7a02")
IFACE_1155R: Final = bytes.fromhex("4e2312e0")

# ---------------------------------------------------------------------------
# ABI selectors of the account, from the canonical signatures.
# ---------------------------------------------------------------------------

PACKED_USER_OPERATION: Final = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
ABI_SIGNATURES: Final[tuple[tuple[str, str], ...]] = (
    ("ABI_VALIDATE_USER_OP", "validateUserOp(" + PACKED_USER_OPERATION + ",bytes32,uint256)"),
    ("ABI_IS_VALID_SIGNATURE", "isValidSignature(bytes32,bytes)"),
    ("ABI_SUPPORTS_INTERFACE", "supportsInterface(bytes4)"),
    ("ABI_ON_721", "onERC721Received(address,address,uint256,bytes)"),
    ("ABI_ON_1155", "onERC1155Received(address,address,uint256,uint256,bytes)"),
    ("ABI_ON_1155_BATCH", "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"),
    ("ABI_TOKENS_RECEIVED", "tokensReceived(address,address,address,uint256,bytes,bytes)"),
    ("ABI_STATE", "state()"),
    ("ABI_MODULE", "module()"),
    ("ABI_INIT_HASH", "initHash()"),
    ("ABI_PQ_ROOT", "pqRoot()"),
    ("ABI_IS_PQ_MODE", "isPqMode()"),
    ("ABI_DECODE_VALIDATION", "decodeValidation(uint8,bytes,bytes,bytes32)"),
)
ABI_VALIDATE_USER_OP: Final = _selector("validateUserOp(" + PACKED_USER_OPERATION + ",bytes32,uint256)")
ABI_IS_VALID_SIGNATURE: Final = _selector("isValidSignature(bytes32,bytes)")
ABI_SUPPORTS_INTERFACE: Final = _selector("supportsInterface(bytes4)")
ABI_ON_721: Final = _selector("onERC721Received(address,address,uint256,bytes)")
ABI_ON_1155: Final = _selector("onERC1155Received(address,address,uint256,uint256,bytes)")
ABI_ON_1155_BATCH: Final = _selector("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)")
ABI_TOKENS_RECEIVED: Final = _selector("tokensReceived(address,address,address,uint256,bytes,bytes)")
ABI_STATE: Final = _selector("state()")
ABI_MODULE: Final = _selector("module()")
ABI_INIT_HASH: Final = _selector("initHash()")
ABI_PQ_ROOT: Final = _selector("pqRoot()")
SEL_IS_PQ_MODE: Final = _selector("isPqMode()")
ABI_IS_PQ_MODE: Final = SEL_IS_PQ_MODE
IID_PQ_RESERVE: Final = bytes(a ^ b for a, b in zip(ABI_PQ_ROOT, SEL_IS_PQ_MODE, strict=True))
ABI_DECODE_VALIDATION: Final = _selector("decodeValidation(uint8,bytes,bytes,bytes32)")
#: Selector name by selector bytes, for every ABI function of the account.
ABI_SELECTOR_NAMES: Final[dict[bytes, str]] = {_selector(text): name for name, text in ABI_SIGNATURES}

KNOWN_SELECTORS: Final = frozenset((*COMPACT_SELECTORS, *ABI_SELECTOR_NAMES))
V050_SELECTORS: Final = frozenset((SEL_UPGRADE, SEL_IS_PQ_MODE))

# ---------------------------------------------------------------------------
# Event topics (Executed is anonymous and has no topic constant).
# ---------------------------------------------------------------------------

TOPIC_KEY_CHANGED: Final = keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)")
TOPIC_PQ_CHANGED: Final = keccak(text="PqChanged(uint32,bytes32[4])")
V04_TOPIC_MIGRATED: Final = keccak(text="Migrated(address,bytes32)")
V04_TOPIC_MODULE_CHANGED: Final = keccak(text="ModuleChanged(uint32,address,bytes32)")
TOPIC_MIGRATED: Final = keccak(text="Migrated(address,bytes32,bytes32)")
UPGRADED_TOPIC: Final = keccak(text="Upgraded(uint32,address,bytes32)")
TOPIC_MODULE_CHANGED: Final = keccak(text="ModuleChanged(uint32,address,bytes32,bytes32)")
TOPIC_CONFIGURED: Final = keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)")
#: `Discover(bytes32 indexed slotHash)`: topic0 of a LOG2 whose second topic is the slot hash; the data is empty.
TOPIC_DISCOVER: Final = keccak(text="Discover(bytes32)")

# ---------------------------------------------------------------------------
# Clone code: the EIP-1167 variant that returns at once on empty calldata.
# ---------------------------------------------------------------------------

_CLONE_CREATION: Final = bytes.fromhex("3d603480600a3d3981f3")
_CLONE_RUNTIME_HEAD: Final = bytes.fromhex("3615603257") + bytes.fromhex("363d3d373d3d3d363d73")
_CLONE_RUNTIME_TAIL: Final = bytes.fromhex("5af43d82803e903d91603057fd5bf3") + bytes.fromhex("5b00")
CLONE_RUNTIME_LENGTH: Final = len(_CLONE_RUNTIME_HEAD) + ADDRESS_LENGTH + len(_CLONE_RUNTIME_TAIL)


def clone_runtime(impl: bytes) -> bytes:
    """Runtime code of a clone of `impl` (52 bytes): the last 52 bytes of its creation code."""
    require_bytes("impl", impl, ADDRESS_LENGTH)
    return _CLONE_RUNTIME_HEAD + impl + _CLONE_RUNTIME_TAIL


def is_clone_runtime(code: bytes) -> bool:
    """Match the 52-byte runtime while allowing any embedded implementation."""
    return (
        len(code) == CLONE_RUNTIME_LENGTH
        and code.startswith(_CLONE_RUNTIME_HEAD)
        and code.endswith(_CLONE_RUNTIME_TAIL)
    )


def clone_init_code(impl: bytes) -> bytes:
    """Creation code of a clone of `impl` (62 bytes): the 10-byte constructor, then the runtime."""
    return _CLONE_CREATION + clone_runtime(impl)


def init_hash(impl: bytes) -> bytes:
    """`INIT_HASH = keccak256(cloneInitCode(impl))`."""
    return keccak(clone_init_code(impl))


if CLONE_RUNTIME_LENGTH != 52 or len(_CLONE_CREATION) + CLONE_RUNTIME_LENGTH != 62:
    raise RuntimeError("clone code lengths disagree with the specification")
