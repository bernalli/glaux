"""Independent ABI and hashing known answers for every pure digest."""

import hashlib

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import digest, encoding, webauthn
from scripts.oracle.tests.support import ACCOUNT, TYPE_STRINGS, ZERO, client_json, domain, typed, uint

FAMILIES = [
    (
        "spend",
        "SPEND",
        ["uint256", "uint64", "uint40", "bytes32"],
        [(1 << 256) - 1, (1 << 64) - 1, (1 << 40) - 1, keccak(b"calls")],
    ),
    ("userop", "USEROP", ["bytes32", "uint40"], [keccak(b"userop"), 123]),
    ("message", "MESSAGE", ["uint256", "bytes32", "uint40"], [1, keccak(b"message"), 456]),
    (
        "config",
        "CONFIG",
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [65535, 4, 3, keccak(b"subject"), keccak(b"new salt")],
    ),
    (
        "pqspend",
        "PQSPEND",
        ["bytes32", "uint256", "uint64", "uint40", "bytes32"],
        [keccak(b"root"), (1 << 256) - 1, (1 << 64) - 1, (1 << 40) - 1, keccak(b"calls")],
    ),
    ("pqcert", "PQCERT", ["bytes32", "bytes32"], [keccak(b"old"), keccak(b"new")]),
    ("migra", "MIGRA", ["bytes32", "address", "bytes32", "bytes32"],
     [keccak(b"root"), ACCOUNT, keccak(b"code"), keccak(b"policy")]),
    (
        "pqmodule",
        "PQMODULE",
        ["bytes32", "uint32", "address", "bytes32", "bytes32"],
        [keccak(b"root"), (1 << 32) - 1, ACCOUNT, keccak(b"code"), keccak(b"policy")],
    ),
]


@pytest.mark.parametrize("family,type_name,types,args", FAMILIES)
def test_digest_family_abi_struct_and_account_envelope(
    family: str, type_name: str, types: list[str], args: list[object]
) -> None:
    """Every field uses full ABI words in normative order and an account-bound envelope."""
    struct = keccak(encode(["bytes32", *types], [keccak(text=TYPE_STRINGS[type_name]), *args]))
    expected = keccak(b"\x19\x00" + ACCOUNT + struct)
    function = getattr(digest, family + "_digest")
    assert function(ACCOUNT, *args) == expected
    other = bytes([1]) * 20
    assert function(other, *args) == keccak(b"\x19\x00" + other + struct)
    assert function(other, *args) != expected


@pytest.mark.parametrize("account", [bytes(20), ACCOUNT, bytes([255]) * 20])
def test_digest_wrap_account_binding(account: bytes) -> None:
    """The raw EIP-191 envelope contains no ABI padding or personal-message prefix."""
    struct = keccak(b"structure")
    assert digest.wrap(account, struct) == keccak(b"\x19\x00" + account + struct)


def test_message_digest_maximal_chain_id() -> None:
    """The message digest binds all 256 chain-id bits in its EIP-191 envelope."""
    chain_id = 2**256 - 1
    message_hash = keccak(b"maximal chain id message")
    valid_until = 456
    type_hash = keccak(text="GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)")
    struct = keccak(
        encode(
            ["bytes32", "uint256", "bytes32", "uint40"],
            [type_hash, chain_id, message_hash, valid_until],
        )
    )
    expected = keccak(b"\x19\x00" + ACCOUNT + struct)
    actual = digest.message_digest(ACCOUNT, chain_id, message_hash, valid_until)
    assert actual == expected
    assert actual != digest.message_digest(ACCOUNT, 2**64 - 1, message_hash, valid_until)


def test_user_op_hash_maximal_chain_id() -> None:
    """EntryPoint hashes the packed operation with an address and a full uint256 chain id."""
    chain_id = 2**256 - 1
    entrypoint = bytes.fromhex("0000000071727de22e5e9d8baf0edac6f37da032")
    user_op = digest.PackedUserOperation(
        sender=ACCOUNT,
        nonce=7,
        init_code=b"",
        call_data=bytes.fromhex("12345678"),
        account_gas_limits=(100_000).to_bytes(16, "big") + (200_000).to_bytes(16, "big"),
        pre_verification_gas=21_000,
        gas_fees=ZERO,
        paymaster_and_data=b"",
        signature=b"independent signature bytes",
    )
    packed_hash = keccak(
        encode(
            ["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
            [
                user_op.sender,
                user_op.nonce,
                keccak(user_op.init_code),
                keccak(user_op.call_data),
                user_op.account_gas_limits,
                user_op.pre_verification_gas,
                user_op.gas_fees,
                keccak(user_op.paymaster_and_data),
            ],
        )
    )
    expected = keccak(encode(["bytes32", "address", "uint256"], [packed_hash, entrypoint, chain_id]))
    actual = digest.user_op_hash(user_op, chain_id)
    assert actual == expected
    assert actual != digest.user_op_hash(user_op, 2**64 - 1)


@pytest.mark.parametrize("value", [0, 1, (1 << 256) - 1])
@pytest.mark.parametrize("data", [b"", b"\0", bytes(range(256))])
@pytest.mark.parametrize("budget", [1, 63, 64, 2**16, 2**32 - 1])
def test_digest_call_known_answer(value: int, data: bytes, budget: int) -> None:
    """Call data is hashed before ABI encoding."""
    expected = keccak(
        encode(
            ["bytes32", "address", "uint256", "uint32", "bytes32"],
            [keccak(text=TYPE_STRINGS["CALL"]), ACCOUNT, value, budget, keccak(data)],
        )
    )
    assert digest.call_hash(encoding.Call(ACCOUNT, value, budget, data)) == expected


@pytest.mark.parametrize("count", [0, 1, 255])
def test_digest_calls_hash_order_and_empty(count: int) -> None:
    """Concatenate hashes without a length prefix; empty calls hash empty bytes."""
    rows = tuple(encoding.Call(ACCOUNT, i, i + 1, uint(i)) for i in range(count))
    hashes = [
        keccak(
            encode(
                ["bytes32", "address", "uint256", "uint32", "bytes32"],
                [keccak(text=TYPE_STRINGS["CALL"]), row.to, row.value, row.min_call_gas, keccak(row.data)],
            )
        )
        for row in rows
    ]
    assert digest.calls_hash(encoding.Calls(rows)) == keccak(b"".join(hashes))


@pytest.mark.parametrize("account", [bytes(20), ACCOUNT, bytes([255]) * 20])
def test_digest_eip712_domain_and_typed_digest(account: bytes) -> None:
    """The kind-4 domain has name/version/account and no chain field; the struct hash follows it unwrapped."""
    struct_hash = keccak(b"struct hash")
    assert digest.eip712_domain_separator(account) == domain(account)
    assert digest.eip712_typed_digest(account, struct_hash) == typed(struct_hash, account)
    assert digest.eip712_typed_digest(account, struct_hash) == keccak(b"\x19\x01" + domain(account) + struct_hash)
    assert not hasattr(digest, "authorize_digest")


@pytest.mark.parametrize("fields_len", [0, 1, 1965, 1966])
def test_digest_client_json_layout_and_length_bound(fields_len: int) -> None:
    """The 36-byte literal plus unpadded base64url has exactly 82 bytes overhead."""
    d, fields = bytes([255]) * 32, b"x" * fields_len
    actual = webauthn.client_data_json(d, fields)
    assert actual == client_json(d, fields)
    assert len(actual) == fields_len + 82 <= 2048
    assert b"=" not in actual and b"/" not in actual and b"+" not in actual


def test_digest_client_json_over_2048_value_error() -> None:
    """Pure construction refuses overlong client data rather than silently truncating.

    The constructor's normative ValueError is distinct from the grammar's
    BadEncoding rejection.
    """
    with pytest.raises(ValueError):
        webauthn.client_data_json(ZERO, b"x" * 1967)


@pytest.mark.parametrize("ad", [bytes(37), bytes(range(255))])
def test_digest_webauthn_message_double_sha256(ad: bytes) -> None:
    """P-256 receives SHA256(authenticatorData || SHA256(clientDataJSON))."""
    cdj = client_json(ZERO, b'"origin":"https://example.invalid"')
    assert webauthn.webauthn_message_hash(ad, cdj) == hashlib.sha256(ad + hashlib.sha256(cdj).digest()).digest()


@pytest.mark.parametrize("pq_root", [ZERO, keccak(b"reserve"), bytes([255]) * 32])
@pytest.mark.parametrize(
    "chain_id,nonce,valid_until", [(0, 0, 0), (1, 1, 1), ((1 << 256) - 1, (1 << 64) - 1, (1 << 40) - 1)]
)
def test_digest_pq_spend_root_first_abi_known_answer(
    pq_root: bytes, chain_id: int, nonce: int, valid_until: int
) -> None:
    """PQ spend puts the reserve root immediately after its typehash.

    The explicit task and operation contract define pqspend_digest(account,
    pq_root, chain_id, nonce, valid_until, calls_hash). They supersede the stale
    exclusion sentence in the pure-interface function enumeration.
    """
    calls_hash = keccak(b"independent calls hash")
    type_hash = keccak(
        text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
    )
    struct = keccak(
        encode(
            ["bytes32", "bytes32", "uint256", "uint64", "uint40", "bytes32"],
            [type_hash, pq_root, chain_id, nonce, valid_until, calls_hash],
        )
    )
    expected = keccak(b"\x19\0" + ACCOUNT + struct)
    assert digest.pqspend_digest(ACCOUNT, pq_root, chain_id, nonce, valid_until, calls_hash) == expected
    assert expected != digest.spend_digest(ACCOUNT, chain_id, nonce, valid_until, calls_hash)


def test_digest_pq_spend_every_root_bit_changes_binding() -> None:
    """Every bit of the complete reserve root participates in the signed digest."""
    root = keccak(b"reserve binding")
    calls_hash = keccak(b"calls binding")
    original = digest.pqspend_digest(ACCOUNT, root, 1, 7, 19, calls_hash)
    for bit in range(256):
        changed = root[: bit // 8] + bytes([root[bit // 8] ^ (1 << (bit % 8))]) + root[bit // 8 + 1 :]
        struct = keccak(
            encode(
                ["bytes32", "bytes32", "uint256", "uint64", "uint40", "bytes32"],
                [keccak(text=TYPE_STRINGS["PQSPEND"]), changed, 1, 7, 19, calls_hash],
            )
        )
        actual = digest.pqspend_digest(ACCOUNT, changed, 1, 7, 19, calls_hash)
        assert actual == keccak(b"\x19\0" + ACCOUNT + struct)
        assert actual != original


@pytest.mark.parametrize("root", [ZERO, keccak(b"shared PQ root"), bytes([255]) * 32])
def test_digest_v19_four_pq_families_are_pairwise_distinct(root: bytes) -> None:
    """All twelve ordered substitutions change the digest, even with the same account/root."""
    module, code_hash, calls_hash = ACCOUNT, keccak(b"module"), keccak(b"calls")
    cases = [
        ("PQCERT", ["bytes32", "bytes32"], [root, root], digest.pqcert_digest(ACCOUNT, root, root)),
        (
            "MIGRA",
            ["bytes32", "address", "bytes32", "bytes32"],
            [root, module, code_hash, ZERO],
            digest.migra_digest(ACCOUNT, root, module, code_hash),
        ),
        (
            "PQSPEND",
            ["bytes32", "uint256", "uint64", "uint40", "bytes32"],
            [root, 1, 7, 19, calls_hash],
            digest.pqspend_digest(ACCOUNT, root, 1, 7, 19, calls_hash),
        ),
        (
            "PQMODULE",
            ["bytes32", "uint32", "address", "bytes32", "bytes32"],
            [root, 1, module, code_hash, ZERO],
            digest.pqmodule_digest(ACCOUNT, root, 1, module, code_hash),
        ),
    ]
    outputs = []
    for family, types, fields, actual in cases:
        struct = keccak(encode(["bytes32", *types], [keccak(text=TYPE_STRINGS[family]), *fields]))
        assert actual == keccak(b"\x19\0" + ACCOUNT + struct)
        outputs.append(actual)
    assert len(set(outputs)) == 4
    for first in range(4):
        for second in range(4):
            assert (outputs[first] == outputs[second]) is (first == second)


@pytest.mark.parametrize(
    "index, expected",
    [
        (2, "6e23e472c0e34a120cccb493a7a32ad580de6a95774466bd95e62d9144821689"),
        (3, "5a369a714247b21dbe407d9c8659438c391a74180bd170fcd6932685301778fb"),
    ],
)
def test_vote_digest_known_answer(index: int, expected: str) -> None:
    operation = bytes(range(32))
    slot = keccak(b"\x03" + bytes(range(20)))
    abi = encode(
        ["bytes32", "bytes32", "uint8", "bytes32"], [keccak(text=TYPE_STRINGS["VOTE"]), operation, index, slot]
    )
    assert len(abi) == 128
    assert keccak(b"\x19\x00" + ACCOUNT + keccak(abi)).hex() == expected
    assert digest.vote_digest(ACCOUNT, operation, index, slot).hex() == expected
    assert digest.vote_digest(bytes(20), operation, index, slot).hex() != expected
    assert digest.vote_digest(ACCOUNT, operation, index, ZERO).hex() != expected
