"""Known answers for the closed constants, selectors, errors and clone bytes."""

import re
from pathlib import Path

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, errors
from scripts.oracle.tests.support import ACCOUNT, DOMAIN, SELECTOR_STRINGS, TYPE_STRINGS

ABI_SIGNATURES = {
    "VALIDATE_USER_OP": (
        "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
    ),
    "IS_VALID_SIGNATURE": "isValidSignature(bytes32,bytes)",
    "SUPPORTS_INTERFACE": "supportsInterface(bytes4)",
    "ON_721": "onERC721Received(address,address,uint256,bytes)",
    "ON_1155": "onERC1155Received(address,address,uint256,uint256,bytes)",
    "ON_1155_BATCH": "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
    "TOKENS_RECEIVED": "tokensReceived(address,address,address,uint256,bytes,bytes)",
    "STATE": "state()",
    "MODULE": "module()",
    "INIT_HASH": "initHash()",
    "PQ_ROOT": "pqRoot()",
    "IS_PQ_MODE": "isPqMode()",
    "DECODE_VALIDATION": "decodeValidation(uint8,bytes,bytes,bytes32)",
}
EVENTS = {
    "KEY_CHANGED": "KeyChanged(uint16,uint8,uint8,bytes32,bytes32)",
    "PQ_CHANGED": "PqChanged(uint32,bytes32[4])",
    "MIGRATED": "Migrated(address,bytes32,bytes32)",
    "MODULE_CHANGED": "ModuleChanged(uint32,address,bytes32,bytes32)",
    "CONFIGURED": "Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)",
    "DISCOVER": "Discover(bytes32)",
}
INTEGERS = {
    "TAG_COMMIT": 16,
    "TAG_SALT": 17,
    "TAG_PQ": 18,
    "NONCE_BITS": 40,
    "UPDATE_NONCE_SHIFT": 40,
    "UPDATE_NONCE_BITS": 16,
    "MODE_PQ": 1 << 56,
    "LOCK": 1 << 57,
    "ROTATED": 1 << 58,
    "UPGRADED": 1 << 59,
    "ANCHORED": 1 << 60,
    "RESERVED_MASK": 7 << 61,
    "LOW64": (1 << 64) - 1,
    "COMMIT_SHIFT": 64,
    "KIND_P256_RAW": 1,
    "KIND_P256_WEBAUTHN": 2,
    "KIND_SECP256K1_RAW": 3,
    "KIND_SECP256K1_EIP712": 4,
    "OP_REPLACE": 1,
    "OP_ADD": 2,
    "OP_REMOVE": 3,
    "OP_INIT_RESERVE": 4,
    "OP_SET_MODULE": 5,
    "MAX_NONCE": (1 << 40) - 1,
    "MAX_UPDATE_NONCE": (1 << 16) - 1,
    "MAX_PQ_EPOCH": (1 << 32) - 1,
    "MAX_MODULE_EPOCH": (1 << 32) - 1,
    "EPOCH_MAX": (1 << 32) - 1,
    "MAX_STEP_PQ": 255,
    "UPGRADE_LEN": 15976,
    "PQ_SIG_LEN": 7889,
    "PQ_PAIR_LEN": 15778,
    "SLH_SIG_LEN": 7856,
    "SLH_PK_LEN": 32,
    "HASH_OPENING_LEN_3": 261,
    "HASH_OPENING_LEN_4": 293,
    "MAX_CF_LEN": 1966,
    "MIN_AD_LEN": 37,
    "MAX_AD_LEN": 255,
    "MAX_VLEN": 32,
}


@pytest.mark.parametrize("name,text", SELECTOR_STRINGS.items())
def test_constants_selector_known_answer(name: str, text: str) -> None:
    """Pin every compact selector to its normative preimage."""
    assert getattr(consts, "SEL_" + name) == keccak(text=text)[:4]


@pytest.mark.parametrize("name,text", TYPE_STRINGS.items())
def test_constants_typehash_known_answer(name: str, text: str) -> None:
    """Pin all listed family typehashes to exact strings."""
    assert getattr(consts, name + "_TYPEHASH") == keccak(text=text)


def test_vote_typehash_known_answer() -> None:
    assert consts.VOTE_TYPEHASH == bytes.fromhex("4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc")
    assert consts.VOTE_TYPEHASH == keccak(text=TYPE_STRINGS["VOTE"])


@pytest.mark.parametrize("name,value", INTEGERS.items())
def test_constants_integer_known_answer(name: str, value: int) -> None:
    """Pin tags, flags, bounds, lengths and kind/op enums."""
    assert getattr(consts, name) == value


@pytest.mark.parametrize("name,text", ABI_SIGNATURES.items())
def test_constants_abi_known_answer(name: str, text: str) -> None:
    """Pin all account ABI selectors, including the full packed tuple signature."""
    assert getattr(consts, "ABI_" + name) == keccak(text=text)[:4]


@pytest.mark.parametrize("name,text", EVENTS.items())
def test_constants_event_known_answer(name: str, text: str) -> None:
    """Pin nonanonymous event topics."""
    assert getattr(consts, "TOPIC_" + name) == keccak(text=text)


@pytest.mark.parametrize(
    "name,text",
    [("STATE", "state"), ("PQ_ROOT", "pqRoot"), ("MODULE", "module"), ("MODULE_HASH", "moduleHash"),
     ("PQ_SCHEME", "pqScheme"), ("PQ_SCHEME_HASH", "pqSchemeHash"), ("PUBLISHED", "published"),
     ("INIT_POLICY", "initPolicy")],
)
def test_constants_storage_slot_known_answer(name: str, text: str) -> None:
    """Each slot uses the hash minus one, not the hash itself."""
    assert getattr(consts, name + "_SLOT") == int.from_bytes(keccak(text="glaux.account." + text)) - 1


def test_published_slot_literal() -> None:
    assert consts.PUBLISHED_SLOT == 0x950E3542763B5B6397DCE247DF4262E41D629B8AC6F68D02015A578F47699B6F


def test_constants_error_closed_order_names_selectors() -> None:
    """Exactly eight errors in normative order, with exact four-byte revert identifiers."""
    names = ("BAD_STATE", "BAD_ENCODING", "BAD_CONFIG", "BAD_AUTH", "EXPIRED", "OVERFLOW", "DUPLICATE", "NO_MODULE")
    solidity = ("BadState", "BadEncoding", "BadConfig", "BadAuth", "Expired", "Overflow", "Duplicate", "NoModule")
    assert tuple(errors.ErrorCode.__members__) == names
    for member, spelling in zip(errors.ErrorCode, solidity, strict=True):
        assert member.solidity_name == spelling
        assert member.selector == keccak(text=spelling + "()")[:4]
    assert errors.ERC1271_MAGIC == bytes.fromhex("1626ba7e")
    assert errors.ERC1271_FAIL == bytes.fromhex("ffffffff")
    assert errors.VALIDATION_FAILED == 1


def test_constants_addresses_hooks_prefix_domain() -> None:
    """Pin addresses, receiver interfaces and the exact 36-byte prefix."""
    expected = {
        "ENTRYPOINT": "0000000071727de22e5e9d8baf0edac6f37da032",
        "NICK": "4e59b44847b379578588920ca78fbf26c0b4956c",
        "SENDER_CREATOR": "efc2c1444ebcc4db75e7613d20c6a62ff67a167c",
        "HOOK_721": "150b7a02",
        "HOOK_1155": "f23a6e61",
        "HOOK_1155_BATCH": "bc197c81",
        "TOKENS_RECEIVED": "0023de29",
        "IFACE_165": "01ffc9a7",
        "IFACE_721R": "150b7a02",
        "IFACE_1155R": "4e2312e0",
    }
    for name, value in expected.items():
        assert getattr(consts, name) == bytes.fromhex(value)
    assert consts.SENDER_CREATOR == keccak(b"\xd6\x94" + bytes.fromhex(expected["ENTRYPOINT"]) + b"\x01")[-20:]
    assert consts.CLIENT_DATA_PREFIX == b'{"type":"webauthn.get","challenge":"'
    assert len(consts.CLIENT_DATA_PREFIX) == 36
    assert consts.EIP712_DOMAIN_TYPEHASH == keccak(text=DOMAIN)


def test_constants_pq_spend_typehash_binds_root_first() -> None:
    """The PQ spend type commits to its root before the chain and transaction fields."""
    expected = "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
    assert consts.PQSPEND_TYPEHASH == keccak(text=expected)


def test_constants_f20_selector_distinction() -> None:
    """Compact selectors avoid all account ABI and enumerated standard selectors.

    executeUserOp is read as the EntryPoint packed-operation tuple plus its
    bytes32 hash; the plan names this function without spelling the tuple.
    """
    compact = tuple(keccak(text=value)[:4] for value in SELECTOR_STRINGS.values())
    assert consts.COMPACT_SELECTORS == compact
    assert len(set(compact)) == 11
    account_abi = {keccak(text=value)[:4] for value in ABI_SIGNATURES.values()}
    standard = {
        bytes.fromhex("01ffc9a7"),
        bytes.fromhex("150b7a02"),
        bytes.fromhex("f23a6e61"),
        bytes.fromhex("bc197c81"),
        bytes.fromhex("0023de29"),
        bytes.fromhex("1626ba7e"),
        keccak(
            text="validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
        )[:4],
        keccak(text="executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)")[:4],
    }
    assert len(standard) == 8
    assert consts.KNOWN_SELECTORS == set(compact) | account_abi
    assert set(compact).isdisjoint(account_abi)
    assert set(compact).isdisjoint(standard)


def test_constants_v14_typehash_distinction() -> None:
    """Custom families are disjoint from the enumerated third-party typehashes.

    The latest standard-list requirement concerns the custom family strings:
    ten account families, the six readable vote structs of kind 4, the
    birth, PQ birth, certificate-key and reserve-key families, and the
    UPGRADE family. The earlier request to include the standard domain itself
    in the external disjointness test is impossible: its literal is exactly
    the no-chainId EIP712Domain below. Preserve twenty-two-way internal
    uniqueness and explicitly assert that intended standard-domain equality.
    The third-party list is the complete nine-string list of spec §11.2 V-14.
    """
    families = [getattr(consts, name + "_TYPEHASH") for name in TYPE_STRINGS]
    families.extend(
        (
            consts.BIRTH_TYPEHASH,
            consts.BIRTHPQ_TYPEHASH,
            consts.PQCERTKEY_TYPEHASH,
            consts.PQRESERVEKEY_TYPEHASH,
            consts.UPGRADE_TYPEHASH,
        )
    )
    assert len(families) == 21
    assert len(set([*families, consts.EIP712_DOMAIN_TYPEHASH])) == 22
    assert not hasattr(consts, "AUTHORIZE_TYPEHASH")
    third_party_strings = (
        "EIP712Domain(string name,string version,address verifyingContract)",
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        "EIP712Domain(uint256 chainId,address verifyingContract)",
        "EIP712Domain(string name,uint256 chainId,address verifyingContract)",
        "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
        "uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
        "SafeMessage(bytes message)",
        "Delegation(address delegatee,uint256 nonce,uint256 expiry)",
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,"
        "uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)",
    )
    external = tuple(keccak(text=value) for value in third_party_strings)
    assert len(set(external)) == 9
    assert set(families).isdisjoint(external)
    assert consts.EIP712_DOMAIN_TYPEHASH == external[0]
    assert consts.EIP712_DOMAIN_TYPEHASH != external[1]


@pytest.mark.parametrize("impl", [bytes(20), ACCOUNT, bytes([255]) * 20])
def test_constants_clone_init_runtime_hash(impl: bytes) -> None:
    """Known clone code is 62 bytes, of which precisely the last 52 are runtime."""
    runtime = (
        bytes.fromhex("3615603257363d3d373d3d3d363d73") + impl + bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    )
    init = bytes.fromhex("3d603480600a3d3981f3") + runtime
    assert len(runtime) == 52 and len(init) == 62
    assert consts.clone_runtime(impl) == runtime
    assert consts.clone_init_code(impl) == init
    assert consts.init_hash(impl) == keccak(init)

def test_upgrade_bridge_constants() -> None:
    assert consts.UPGRADED_TOPIC.hex() == "cf40e0194af93e523d7283c0380ffa8508f40bea7c662d303930da2cdedaffe6"
    assert consts.CORE_LAYOUT.hex() == "42fae702b1dea5707e529161be538b334fa8bf9db538f6cf8b35afaeba5bd95e"
    assert consts.RELAY_SIGNATURE_SELECTOR == keccak(text="relaySignature(bytes,address)")[:4]


def test_live_classifier_inventory_and_layout_probe():
    src = Path(__file__).resolve().parents[3] / "src"
    checks = (src / "GlauxChecks.sol").read_text()
    classifier = checks.split("function _isAccountAbi", 1)[1].split("function relaySignature", 1)[0]
    names = set(re.findall(r"GlauxAccount\.(\w+)\.selector", classifier))
    assert names == {signature.split("(")[0] for signature in ABI_SIGNATURES.values()}

    constants = (src / "lib" / "GlauxConstants.sol").read_text()
    compact = constants.split("function isCompactSelector", 1)[1].split("}", 1)[0]
    assert set(re.findall(r"sel == (SEL_\w+)", compact)) == set(consts.SELECTORS_BY_NAME)

    account = (src / "GlauxAccount.sol").read_text()
    assert "bytes4 probe = G.SEL_LAYOUT;" in account
    assert "staticcall(30000, target, 0, 4, 0, 32)" in account
