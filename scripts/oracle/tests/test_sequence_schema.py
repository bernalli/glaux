"""Strict blind readers for worlds, contexts, actions and ordered two-world sequences.

Reading choices: sequences use vectors.load_document; storage keys and values are
uint256 minimal hex, and nested fixture names follow the camelCase JSON convention.
The interface leaves the parsed sequence return type unspecified.
"""

import json
from copy import deepcopy
from dataclasses import replace
from typing import Any, Callable

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import vectors, world
from scripts.oracle.glaux_oracle.errors import VectorFormatError
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.tests.world_support import (
    BENEFICIARY,
    DEADLINE,
    EP,
    LOCK,
    MULTI,
    NFT,
    ORIGIN,
    STATE_SLOT,
    TOKEN,
    Config,
    action_json,
    context,
    context_json,
    handle_ops,
    inner_handle_op,
    make_world,
    pq_state,
    spend,
    spend_digest,
    user_op,
    userop_hash,
    validate_call,
    word,
    world_json,
)


def _hex(value: bytes) -> str:
    """Encode bytes independently and retain exact fixed widths."""
    return "0x" + value.hex()


def _reject(reader: Callable[[Any], Any], data: Any, reason: str, pointer: str) -> None:
    """Require the exact public diagnostic for the sole malformed field."""
    with pytest.raises(VectorFormatError) as caught:
        reader(data)
    assert caught.value.reason == reason
    assert caught.value.pointer == pointer


def _born_state(cfg: Config) -> int:
    """The state word a birth leaves: ANCHORED, ROTATED and the high 192 bits of the commitment."""
    return pq_state(cfg, rotated=True)


def _sequence() -> dict[str, Any]:
    """An empty-data receive provides a fully independent exact expected transition.

    The declared worlds hold the born state: the documents derived from this one execute curve
    authorisations on them, and a state without ROTATED opens no commitment.
    """
    cfg = Config()
    pre = make_world(cfg, state=_born_state(cfg))
    post = deepcopy(pre)
    post.accounts[ORIGIN] = replace(post.accounts[ORIGIN], nonce=post.accounts[ORIGIN].nonce + 1)
    action = world.Action(sender=ORIGIN, to=cfg.address, value=0, data=b"", gas=1_000_000)
    return {
        "format": "glaux.sequence/1",
        "id": "sequence/receive",
        "worlds": {
            "A": {"pre": world_json(pre), "context": context_json(context(chain_id=1))},
            "B": {"pre": world_json(pre), "context": context_json(context(chain_id=2))},
        },
        "steps": [
            {
                "world": "A",
                "action": action_json(action),
                "expected": {
                    "status": "success",
                    "returndata": "0x",
                    "error": None,
                    "post": world_json(post),
                    "events": [],
                    "frames": [
                        {
                            "depth": "0x0",
                            "kind": "CALL",
                            "sender": _hex(ORIGIN),
                            "to": _hex(cfg.address),
                            "codeAddress": _hex(cfg.address),
                            "value": "0x0",
                            "input": "0x",
                            "status": "success",
                            "output": "0x",
                            "unmodelledInputWords": [],
                        }
                    ],
                    "writes": [],
                    "userOps": [],
                },
            }
        ],
    }


def _load_sequence(data: dict[str, Any]) -> Any:
    """Use the public document reader for the sequence format discriminator."""
    return vectors.load_document(json.dumps(data))


def _frame(
    depth: int, sender: bytes, to: bytes, data: bytes, output: bytes, unknown: tuple[int, ...] = ()
) -> dict[str, Any]:
    """Build a complete successful CALL frame without an oracle serializer."""
    return {
        "depth": hex(depth),
        "kind": "CALL",
        "sender": _hex(sender),
        "to": _hex(to),
        "codeAddress": _hex(to),
        "value": "0x0",
        "input": _hex(data),
        "status": "success",
        "output": _hex(output),
        "unmodelledInputWords": [hex(index) for index in unknown],
    }


def _result_object(document: dict[str, Any], collection: str, index: int) -> dict[str, Any]:
    """Locate the same event or per-operation object inside the grouped schema."""
    obj = document["steps"][0]["expected"][collection][index]
    return obj["results"][0] if collection == "userOps" else obj


def _result_pointer(collection: str, index: int) -> str:
    """Keep exact diagnostics at the nested operation, not its handleOps wrapper."""
    suffix = "/results/0" if collection == "userOps" else ""
    return f"/steps/0/expected/{collection}/{index}" + suffix


def _userop_sequence() -> dict[str, Any]:
    """Build an independent schema fixture with real operation/log encodings.

    Unknown inner-call input words are explicitly zeroed and marked; all other
    frame bytes and the grouping of the one handleOps call are independently built.
    """
    cfg = Config()
    pre = make_world(cfg, state=_born_state(cfg))
    post = deepcopy(pre)
    post.accounts[ORIGIN] = replace(post.accounts[ORIGIN], nonce=post.accounts[ORIGIN].nonce + 1)
    post.accounts[EP].fixture["nonces"][cfg.address][0] = 1
    op = user_op(cfg)
    op_hash = userop_hash(op)
    action = world.Action(sender=ORIGIN, to=EP, value=0, data=handle_ops((op,)), gas=10_000_000)
    document = _sequence()
    document["id"] = "sequence/userop-schema"
    document["steps"] = [
        {
            "world": "A",
            "action": action_json(action),
            "expected": {
                "status": "success",
                "returndata": "0x",
                "error": None,
                "post": world_json(post),
                "events": [
                    {
                        "address": _hex(EP),
                        "topics": [_hex(keccak(text="BeforeExecution()"))],
                        "data": "0x",
                        "unmodelledWords": [],
                    },
                    {
                        "address": _hex(EP),
                        "topics": [
                            _hex(
                                keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
                            ),
                            _hex(op_hash),
                            _hex(bytes(12) + cfg.address),
                            _hex(bytes(32)),
                        ],
                        "data": _hex(encode(["uint256", "bool", "uint256", "uint256"], [0, True, 0, 0])),
                        "unmodelledWords": ["0x3"],
                    },
                ],
                "frames": [
                    _frame(0, ORIGIN, EP, action.data, b""),
                    _frame(1, EP, cfg.address, validate_call(op), word(2000 << 160)),
                    _frame(1, EP, EP, inner_handle_op(op), word(0), (13, 14)),
                    _frame(2, EP, cfg.address, op["callData"], b""),
                    _frame(1, EP, BENEFICIARY, b"", b""),
                ],
                "writes": [],
                "userOps": [
                    {
                        "frameIndex": "0x0",
                        "status": "success",
                        "results": [
                            {
                                "index": "0x0",
                                "userOpHash": _hex(op_hash),
                                "validated": True,
                                "success": True,
                                "revertReason": "0x",
                                "actualGasCost": "0x0",
                                "actualGasUsed": None,
                            },
                        ],
                    }
                ],
            },
        }
    ]
    return document


def _set_path(data: Any, path: tuple[Any, ...], value: Any) -> None:
    """Mutate exactly one leaf of an otherwise valid document."""
    for element in path[:-1]:
        data = data[element]
    data[path[-1]] = value


def _pointer(path: tuple[Any, ...]) -> str:
    """Escape object member names using RFC 6901."""
    return "".join("/" + str(item).replace("~", "~0").replace("/", "~1") for item in path)


def test_world_context_action_positive_round_trip() -> None:
    """The independent serializers provide all required fields and canonical values."""
    cfg = Config()
    pre = make_world(cfg)
    ctx = context()
    action = world.Action(sender=ORIGIN, to=cfg.address, value=0, data=b"", gas=1_000_000)
    assert world.load_world(world_json(pre)) == pre
    assert world.load_context(context_json(ctx)) == ctx
    assert world.load_action(action_json(action)) == action


def test_sequence_accepts_complete_worlds_and_is_independent_of_member_order() -> None:
    """Object member order is irrelevant; transaction order is preserved in the input."""
    data = _sequence()
    _load_sequence(data)

    def reverse(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: reverse(child) for key, child in reversed(value.items())}
        if isinstance(value, list):
            return [reverse(child) for child in value]
        return value

    _load_sequence(reverse(data))


@pytest.mark.parametrize(
    "reader_name,field",
    [
        ("world", "components"),
        ("world", "accounts"),
        ("context", "chainId"),
        ("context", "number"),
        ("context", "timestamp"),
        ("context", "basefee"),
        ("context", "coinbase"),
        ("context", "prevrandao"),
        ("context", "gasprice"),
        ("action", "sender"),
        ("action", "to"),
        ("action", "value"),
        ("action", "data"),
        ("action", "gas"),
    ],
)
def test_readers_reject_every_missing_required_field(reader_name: str, field: str) -> None:
    """Missing-field pointers name the missing member, not merely its parent."""
    data = _sequence()
    objects = {
        "world": data["worlds"]["A"]["pre"],
        "context": data["worlds"]["A"]["context"],
        "action": data["steps"][0]["action"],
    }
    obj = objects[reader_name]
    del obj[field]
    _reject(getattr(world, "load_" + reader_name), obj, "MISSING_FIELD", "/" + field)


@pytest.mark.parametrize("reader_name", ["world", "context", "action"])
@pytest.mark.parametrize("bad", [None, True, 0, "0x0", []])
def test_readers_reject_non_object_roots(reader_name: str, bad: Any) -> None:
    """Readers reject null, primitive and array roots without coercion."""
    _reject(getattr(world, "load_" + reader_name), bad, "WRONG_TYPE", "")


@pytest.mark.parametrize("reader_name", ["world", "context", "action"])
def test_readers_reject_extra_fields_with_pointer_escaping(reader_name: str) -> None:
    """An unknown member containing slash and tilde has an exact escaped pointer."""
    data = _sequence()
    obj = {
        "world": data["worlds"]["A"]["pre"],
        "context": data["worlds"]["A"]["context"],
        "action": data["steps"][0]["action"],
    }[reader_name]
    obj["extra/~"] = "0x0"
    _reject(getattr(world, "load_" + reader_name), obj, "EXTRA_FIELD", "/extra~1~0")


@pytest.mark.parametrize("field", ["kind", "balance", "nonce", "codeSize", "codeHash", "storage", "fixture"])
def test_world_account_missing_fields_are_not_defaulted(field: str) -> None:
    """Even explicit zero-valued account fields must be present."""
    data = world_json(make_world())
    address = _hex(Config().address)
    del data["accounts"][address][field]
    _reject(world.load_world, data, "MISSING_FIELD", f"/accounts/{address}/{field}")


@pytest.mark.parametrize(
    "field,bad,reason",
    [
        ("kind", "unknown", "OUT_OF_RANGE"),
        ("kind", 1, "WRONG_TYPE"),
        ("balance", -1, "WRONG_TYPE"),
        ("balance", "-0x1", "BAD_HEX"),
        ("balance", "0x00", "BAD_HEX"),
        ("balance", "0xA", "BAD_HEX"),
        ("balance", hex(1 << 256), "OUT_OF_RANGE"),
        ("nonce", True, "WRONG_TYPE"),
        ("nonce", hex(1 << 256), "OUT_OF_RANGE"),
        ("codeSize", None, "WRONG_TYPE"),
        ("codeSize", "0x01", "BAD_HEX"),
        ("codeHash", "0x01", "BAD_HEX"),
        ("storage", [], "WRONG_TYPE"),
        ("fixture", [], "WRONG_TYPE"),
    ],
)
def test_world_account_malformed_scalar_families(field: str, bad: Any, reason: str) -> None:
    """Malformed account scalars fail with the exact cause and leaf location."""
    data = world_json(make_world())
    address = _hex(Config().address)
    data["accounts"][address][field] = bad
    _reject(world.load_world, data, reason, f"/accounts/{address}/{field}")


@pytest.mark.parametrize("field", ["impl", "entry", "p256Soft", "slhVerifier"])
def test_world_requires_all_declared_components(field: str) -> None:
    """Component references cannot be silently supplied by constants."""
    data = world_json(make_world())
    del data["components"][field]
    _reject(world.load_world, data, "MISSING_FIELD", "/components/" + field)


def test_world_rejects_undeclared_component_reference() -> None:
    """A canonical address still must be declared in the supplied account domain."""
    data = world_json(make_world())
    data["components"]["impl"] = _hex(bytes.fromhex("ef" * 20))
    _reject(world.load_world, data, "UNDECLARED_REF", "/components/impl")


def test_world_rejects_clone_code_hash_inconsistent_with_implementation() -> None:
    """The clone code hash is derived, not an arbitrary trusted declaration."""
    data = world_json(make_world())
    address = _hex(Config().address)
    data["accounts"][address]["codeHash"] = _hex(bytes(32))
    _reject(world.load_world, data, "INCONSISTENT", f"/accounts/{address}/codeHash")


@pytest.mark.parametrize(
    "bad,reason", [(0, "WRONG_TYPE"), (True, "WRONG_TYPE"), ("0x01", "BAD_HEX"), (hex(1 << 256), "OUT_OF_RANGE")]
)
def test_world_storage_values_obey_uint256_encoding(bad: Any, reason: str) -> None:
    """The storage map does not bypass integer encoding and range validation."""
    data = world_json(make_world())
    address = _hex(Config().address)
    slot = hex(STATE_SLOT)
    data["accounts"][address]["storage"][slot] = bad
    _reject(world.load_world, data, reason, f"/accounts/{address}/storage/{slot}")


@pytest.mark.parametrize("bad,reason", [("0x00", "BAD_HEX"), ("0xF", "BAD_HEX"), (hex(1 << 256), "OUT_OF_RANGE")])
def test_world_storage_keys_obey_uint256_encoding(bad: str, reason: str) -> None:
    """Map keys cannot smuggle non-canonical or out-of-range storage indices."""
    data = world_json(make_world())
    address = _hex(Config().address)
    storage = data["accounts"][address]["storage"]
    value = storage.pop(hex(STATE_SLOT))
    storage[bad] = value
    _reject(world.load_world, data, reason, f"/accounts/{address}/storage/{bad}")


@pytest.mark.parametrize(
    "fixture,field",
    [
        (TOKEN, "balances"),
        (TOKEN, "allowances"),
        (NFT, "owners"),
        (NFT, "approvals"),
        (NFT, "operators"),
        (MULTI, "balances"),
        (MULTI, "operators"),
        (EP, "nonces"),
        (EP, "deposits"),
    ],
)
def test_world_nested_fixture_maps_are_required(fixture: bytes, field: str) -> None:
    """Declared assets and authorisations cannot be omitted to imply an empty domain."""
    data = world_json(make_world())
    address = _hex(fixture)
    del data["accounts"][address]["fixture"][field]
    _reject(world.load_world, data, "MISSING_FIELD", f"/accounts/{address}/fixture/{field}")


@pytest.mark.parametrize(
    "bad,reason", [("yes", "WRONG_TYPE"), ("0x1", "WRONG_TYPE"), (1, "WRONG_TYPE"), (None, "WRONG_TYPE")]
)
def test_world_operator_flags_are_json_booleans(bad: Any, reason: str) -> None:
    """Operators have a boolean schema; integers and strings are not truthy substitutes."""
    data = world_json(make_world())
    address = _hex(NFT)
    owner = _hex(Config().address)
    operator = _hex(ORIGIN)
    data["accounts"][address]["fixture"]["operators"][owner][operator] = bad
    _reject(world.load_world, data, reason, f"/accounts/{address}/fixture/operators/{owner}/{operator}")


def test_world_token_holder_keys_must_reference_declared_accounts() -> None:
    """A well-formed holder address outside the world is an undeclared reference."""
    data = world_json(make_world())
    address = _hex(TOKEN)
    unknown = "0x" + "ef" * 20
    data["accounts"][address]["fixture"]["balances"][unknown] = "0x0"
    _reject(world.load_world, data, "UNDECLARED_REF", f"/accounts/{address}/fixture/balances/{unknown}")


@pytest.mark.parametrize(
    "field,bad,reason",
    [
        ("chainId", 1, "WRONG_TYPE"),
        ("chainId", True, "WRONG_TYPE"),
        ("chainId", "0x01", "BAD_HEX"),
        ("chainId", hex(1 << 256), "OUT_OF_RANGE"),
        ("number", "0X1", "BAD_HEX"),
        ("number", "0x", "BAD_HEX"),
        ("timestamp", "0xG", "BAD_HEX"),
        ("timestamp", hex(1 << 256), "OUT_OF_RANGE"),
        ("coinbase", "0x1234", "BAD_HEX"),
        ("coinbase", None, "WRONG_TYPE"),
        ("prevrandao", "0x1", "BAD_HEX"),
        ("prevrandao", 1, "WRONG_TYPE"),
        ("basefee", [], "WRONG_TYPE"),
        ("gasprice", {}, "WRONG_TYPE"),
    ],
)
def test_context_malformed_scalar_families(field: str, bad: Any, reason: str) -> None:
    """Context values use canonical wire types rather than Python coercions."""
    data = context_json(context())
    data[field] = bad
    _reject(world.load_context, data, reason, "/" + field)


@pytest.mark.parametrize(
    "field,bad,reason",
    [
        ("sender", "0x01", "BAD_HEX"),
        ("sender", 1, "WRONG_TYPE"),
        ("to", "0x" + "AB" * 20, "BAD_HEX"),
        ("to", None, "WRONG_TYPE"),
        ("value", "0x00", "BAD_HEX"),
        ("value", hex(1 << 256), "OUT_OF_RANGE"),
        ("value", True, "WRONG_TYPE"),
        ("gas", -1, "WRONG_TYPE"),
        ("gas", hex(1 << 256), "OUT_OF_RANGE"),
        ("data", "0x1", "BAD_HEX"),
        ("data", "0xAA", "BAD_HEX"),
        ("data", [0], "WRONG_TYPE"),
    ],
)
def test_action_malformed_scalar_families(field: str, bad: Any, reason: str) -> None:
    """Byte payloads and amounts are checked before an action enters execution."""
    data = _sequence()["steps"][0]["action"]
    data[field] = bad
    _reject(world.load_action, data, reason, "/" + field)


@pytest.mark.parametrize(
    "path", [(), ("worlds", "A"), ("steps", 0), ("steps", 0, "expected"), ("steps", 0, "expected", "frames", 0)]
)
def test_sequence_every_object_level_is_closed(path: tuple[Any, ...]) -> None:
    """Top-level and nested sequence structures reject undeclared members."""
    data = _sequence()
    current = data
    for part in path:
        current = current[part]
    current["extra"] = "0x0"
    _reject(_load_sequence, data, "EXTRA_FIELD", _pointer(path + ("extra",)))


@pytest.mark.parametrize(
    "path",
    [
        ("format",),
        ("id",),
        ("worlds",),
        ("steps",),
        ("worlds", "A", "pre"),
        ("worlds", "A", "context"),
        ("steps", 0, "world"),
        ("steps", 0, "action"),
        ("steps", 0, "expected"),
        ("steps", 0, "expected", "post"),
        ("steps", 0, "expected", "writes"),
        ("steps", 0, "expected", "userOps"),
    ],
)
def test_sequence_missing_fields_are_rejected(path: tuple[Any, ...]) -> None:
    """No sequence step or expected-state field has a silent default."""
    data = _sequence()
    current = data
    for part in path[:-1]:
        current = current[part]
    del current[path[-1]]
    _reject(_load_sequence, data, "MISSING_FIELD", _pointer(path))


@pytest.mark.parametrize(
    "path,bad,reason",
    [
        (("format",), "glaux.sequence/2", "BAD_FORMAT"),
        (("id",), 1, "WRONG_TYPE"),
        (("worlds",), [], "WRONG_TYPE"),
        (("steps",), {}, "WRONG_TYPE"),
        (("steps", 0, "world"), "C", "UNDECLARED_REF"),
        (("steps", 0, "action", "to"), "0x" + "ef" * 20, "UNDECLARED_REF"),
        (("steps", 0, "action", "sender"), "0x" + "ef" * 20, "UNDECLARED_REF"),
        (("worlds", "A", "context", "coinbase"), "0x" + "ef" * 20, "UNDECLARED_REF"),
        (("worlds", "B", "context", "chainId"), "0x1", "INCONSISTENT"),
        (("steps", 0, "expected", "status"), "ok", "OUT_OF_RANGE"),
        (("steps", 0, "expected", "returndata"), "0x1", "BAD_HEX"),
        (("steps", 0, "expected", "writes"), {}, "WRONG_TYPE"),
        (("steps", 0, "expected", "frames", 0, "kind"), "OTHER", "OUT_OF_RANGE"),
    ],
)
def test_sequence_malformed_values_and_references(path: tuple[Any, ...], bad: Any, reason: str) -> None:
    """The document reader reports the original nested pointer unchanged."""
    data = _sequence()
    _set_path(data, path, bad)
    _reject(_load_sequence, data, reason, _pointer(path))


@pytest.mark.parametrize(
    "path",
    [
        ("format",),
        ("worlds", "A", "context", "timestamp"),
        ("worlds", "A", "pre", "accounts", _hex(TOKEN), "fixture", "mode"),
        ("steps", 0, "action", "gas"),
        ("steps", 0, "expected", "status"),
    ],
)
def test_sequence_duplicate_keys_at_nested_locations(path: tuple[Any, ...]) -> None:
    """Duplicates are retained in the raw text until the strict reader diagnoses them."""
    data = _sequence()
    current = data
    for part in path[:-1]:
        current = current[part]
    sentinel = "duplicate-marker"
    original = current[path[-1]]
    current[path[-1]] = sentinel
    text = json.dumps(data)
    key = json.dumps(path[-1])
    needle = key + ": " + json.dumps(sentinel)
    pair = key + ": " + json.dumps(original)
    assert text.count(needle) == 1
    text = text.replace(needle, pair + ", " + pair)
    _reject(vectors.load_document, text, "DUPLICATE_KEY", _pointer(path))


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_sequence_nonfinite_json_numbers_are_not_wrong_type(literal: str) -> None:
    """The parser distinguishes prohibited nonfinite constants from ordinary wrong types."""
    data = _sequence()
    data["steps"][0]["action"]["value"] = "nonfinite-marker"
    text = json.dumps(data).replace('"nonfinite-marker"', literal)
    _reject(vectors.load_document, text, "NON_FINITE", "/steps/0/action/value")


@pytest.mark.parametrize("cut", [0, 1, 2, 8, 31, -1, -2, -5, -20])
def test_sequence_truncated_json_is_invalid_json(cut: int) -> None:
    """Truncation at outer, nested and tail boundaries cannot become a partial sequence."""
    text = json.dumps(_sequence())
    _reject(vectors.load_document, text[:cut], "INVALID_JSON", "")


@pytest.mark.parametrize("suffix", ["{}", "[]", "null", "x"])
def test_sequence_rejects_trailing_json_document(suffix: str) -> None:
    """Successful parsing must consume the entire document."""
    _reject(vectors.load_document, json.dumps(_sequence()) + suffix, "INVALID_JSON", "")


@pytest.mark.parametrize(
    "key,bad,reason",
    [
        ("nonces", hex(1 << 192), "OUT_OF_RANGE"),
        ("nonces", "0x00", "BAD_HEX"),
    ],
)
def test_world_entrypoint_nonce_map_keys_have_declared_width(key: str, bad: str, reason: str) -> None:
    """Nested numeric map keys receive the same canonical validation as values."""
    data = world_json(make_world())
    account = _hex(Config().address)
    nonce_map = data["accounts"][_hex(EP)]["fixture"][key][account]
    value = nonce_map.pop("0x0")
    nonce_map[bad] = value
    pointer = f"/accounts/{_hex(EP)}/fixture/{key}/{account}/{bad}"
    _reject(world.load_world, data, reason, pointer)


@pytest.mark.parametrize("sequence", [1 << 64, (1 << 256) - 1])
def test_world_entrypoint_nonce_sequence_storage_is_uint256(sequence: int) -> None:
    """The reference mapping stores uint256; only the incoming packed nonce is split."""
    expected = make_world()
    expected.accounts[EP].fixture["nonces"][Config().address][0] = sequence
    assert world.load_world(world_json(expected)) == expected


@pytest.mark.parametrize("bad,reason", [(hex(1 << 256), "OUT_OF_RANGE"), (True, "WRONG_TYPE"), (1, "WRONG_TYPE")])
def test_world_entrypoint_nonce_sequence_requires_encoded_uint256(bad: Any, reason: str) -> None:
    """Stored sequence values reject overflow and Python booleans masquerading as integers."""
    data = world_json(make_world())
    account = _hex(Config().address)
    data["accounts"][_hex(EP)]["fixture"]["nonces"][account]["0x0"] = bad
    _reject(world.load_world, data, reason, f"/accounts/{_hex(EP)}/fixture/nonces/{account}/0x0")


def test_sequence_accepts_log_gas_markers_and_userop_gas_fields() -> None:
    """Real event bytes carry the explicit unknown-gas marker in a structural fixture."""
    document = _userop_sequence()
    _load_sequence(document)


@pytest.mark.parametrize(
    "collection,index,field",
    [
        ("events", 0, "unmodelledWords"),
        ("events", 1, "unmodelledWords"),
        ("userOps", 0, "actualGasCost"),
        ("userOps", 0, "actualGasUsed"),
    ],
)
def test_sequence_gas_metadata_fields_are_required(collection: str, index: int, field: str) -> None:
    """Empty markers and null measurements are required fields, never implicit defaults."""
    document = _userop_sequence()
    del _result_object(document, collection, index)[field]
    _reject(_load_sequence, document, "MISSING_FIELD", _result_pointer(collection, index) + "/" + field)


@pytest.mark.parametrize("collection,index", [("events", 0), ("events", 1), ("userOps", 0)])
def test_sequence_log_and_userop_objects_remain_closed(collection: str, index: int) -> None:
    """Adding metadata does not open the event or user-operation object schema."""
    document = _userop_sequence()
    _result_object(document, collection, index)["extra/~"] = None
    _reject(_load_sequence, document, "EXTRA_FIELD", _result_pointer(collection, index) + "/extra~1~0")


@pytest.mark.parametrize("bad", [None, True, 3, "0x3", {}])
def test_sequence_unmodelled_words_requires_array(bad: Any) -> None:
    """A scalar gas marker is not interchangeable with the required index array."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["events"][1]["unmodelledWords"] = bad
    _reject(_load_sequence, document, "WRONG_TYPE", "/steps/0/expected/events/1/unmodelledWords")


@pytest.mark.parametrize(
    "bad,reason",
    [
        (3, "WRONG_TYPE"),
        (True, "WRONG_TYPE"),
        (None, "WRONG_TYPE"),
        ([], "WRONG_TYPE"),
        ("0x03", "BAD_HEX"),
        ("0X3", "BAD_HEX"),
        ("0xA", "BAD_HEX"),
        ("0x", "BAD_HEX"),
        ("-0x1", "BAD_HEX"),
        (hex(1 << 256), "OUT_OF_RANGE"),
    ],
)
def test_sequence_unmodelled_word_indices_are_canonical_uint256(bad: Any, reason: str) -> None:
    """The default numeric width applies to markers; booleans cannot pass as integers."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["events"][1]["unmodelledWords"][0] = bad
    _reject(_load_sequence, document, reason, "/steps/0/expected/events/1/unmodelledWords/0")


@pytest.mark.parametrize(
    "bad,reason",
    [
        (0, "WRONG_TYPE"),
        (False, "WRONG_TYPE"),
        (None, "WRONG_TYPE"),
        ([], "WRONG_TYPE"),
        ("0x00", "BAD_HEX"),
        ("0X0", "BAD_HEX"),
        ("0xA", "BAD_HEX"),
        ("0x", "BAD_HEX"),
        ("-0x1", "BAD_HEX"),
        (hex(1 << 256), "OUT_OF_RANGE"),
    ],
)
def test_sequence_userop_gas_cost_requires_canonical_uint256(bad: Any, reason: str) -> None:
    """Known zero cost is an encoded integer, not a JSON number or an unknown value."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["userOps"][0]["results"][0]["actualGasCost"] = bad
    _reject(_load_sequence, document, reason, "/steps/0/expected/userOps/0/results/0/actualGasCost")


@pytest.mark.parametrize("bad", [0, False, "0x0", "0x1", "null", [], {}])
def test_sequence_userop_gas_used_requires_json_null(bad: Any) -> None:
    """An unmodelled measurement must not silently become a measured zero."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["userOps"][0]["results"][0]["actualGasUsed"] = bad
    _reject(_load_sequence, document, "WRONG_TYPE", "/steps/0/expected/userOps/0/results/0/actualGasUsed")


@pytest.mark.parametrize(
    "collection,index,field,bad,reason",
    [
        ("events", 1, "address", "0x01", "BAD_HEX"),
        ("events", 1, "topics", {}, "WRONG_TYPE"),
        ("events", 1, "data", "0x1", "BAD_HEX"),
        ("userOps", 0, "index", True, "WRONG_TYPE"),
        ("userOps", 0, "index", hex(1 << 256), "OUT_OF_RANGE"),
        ("userOps", 0, "userOpHash", "0x01", "BAD_HEX"),
        ("userOps", 0, "validated", "true", "WRONG_TYPE"),
        ("userOps", 0, "success", 1, "WRONG_TYPE"),
        ("userOps", 0, "revertReason", "0x1", "BAD_HEX"),
    ],
)
def test_sequence_populated_log_and_userop_scalar_fields(
    collection: str, index: int, field: str, bad: Any, reason: str
) -> None:
    """The new populated fixture also checks the surrounding event and result scalars."""
    document = _userop_sequence()
    _result_object(document, collection, index)[field] = bad
    _reject(_load_sequence, document, reason, _result_pointer(collection, index) + "/" + field)


@pytest.mark.parametrize(
    "collection,index,field",
    [
        ("events", 1, "unmodelledWords"),
        ("userOps", 0, "actualGasCost"),
        ("userOps", 0, "actualGasUsed"),
    ],
)
def test_sequence_duplicate_gas_metadata_keys(collection: str, index: int, field: str) -> None:
    """Duplicate metadata keys cannot be erased by an ordinary dictionary parse."""
    document = _userop_sequence()
    obj = _result_object(document, collection, index)
    original = obj[field]
    obj[field] = "duplicate-gas-marker"
    text = json.dumps(document)
    key = json.dumps(field)
    needle = key + ': "duplicate-gas-marker"'
    pair = key + ": " + json.dumps(original)
    assert text.count(needle) == 1
    text = text.replace(needle, pair + ", " + pair)
    _reject(vectors.load_document, text, "DUPLICATE_KEY", _result_pointer(collection, index) + "/" + field)


@pytest.mark.parametrize(
    "field,bad,reason",
    [
        ("frameIndex", True, "WRONG_TYPE"),
        ("frameIndex", 0, "WRONG_TYPE"),
        ("frameIndex", "0x00", "BAD_HEX"),
        ("frameIndex", hex(1 << 256), "OUT_OF_RANGE"),
        ("status", "ok", "OUT_OF_RANGE"),
        ("status", 1, "WRONG_TYPE"),
        ("results", {}, "WRONG_TYPE"),
        ("results", None, "WRONG_TYPE"),
    ],
)
def test_sequence_handle_ops_call_scalar_fields(field: str, bad: Any, reason: str) -> None:
    """The grouping wrapper of one handleOps call is typed like every other result object."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["userOps"][0][field] = bad
    _reject(_load_sequence, document, reason, "/steps/0/expected/userOps/0/" + field)


@pytest.mark.parametrize("field", ["frameIndex", "status", "results"])
def test_sequence_handle_ops_call_fields_are_required(field: str) -> None:
    """No field of the grouping wrapper has an implicit default."""
    document = _userop_sequence()
    del document["steps"][0]["expected"]["userOps"][0][field]
    _reject(_load_sequence, document, "MISSING_FIELD", "/steps/0/expected/userOps/0/" + field)


def test_sequence_handle_ops_call_object_is_closed() -> None:
    """The grouping wrapper rejects an extra key at its own pointer."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["userOps"][0]["extra"] = None
    _reject(_load_sequence, document, "EXTRA_FIELD", "/steps/0/expected/userOps/0/extra")


def test_sequence_handle_ops_call_duplicate_key() -> None:
    """A duplicated wrapper key cannot be erased by an ordinary dictionary parse."""
    text = json.dumps(_userop_sequence())
    needle = '"frameIndex": "0x0"'
    assert text.count(needle) == 1
    text = text.replace(needle, needle + ", " + needle)
    _reject(vectors.load_document, text, "DUPLICATE_KEY", "/steps/0/expected/userOps/0/frameIndex")


def test_sequence_frame_unmodelled_input_words_is_required() -> None:
    """The empty marker list is explicit on every frame, never an implicit default."""
    document = _userop_sequence()
    del document["steps"][0]["expected"]["frames"][0]["unmodelledInputWords"]
    _reject(_load_sequence, document, "MISSING_FIELD", "/steps/0/expected/frames/0/unmodelledInputWords")


@pytest.mark.parametrize("bad", [None, True, 13, "0xd", {}])
def test_sequence_frame_unmodelled_input_words_requires_array(bad: Any) -> None:
    """A scalar marker is not interchangeable with the required index array."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["frames"][2]["unmodelledInputWords"] = bad
    _reject(_load_sequence, document, "WRONG_TYPE", "/steps/0/expected/frames/2/unmodelledInputWords")


@pytest.mark.parametrize(
    "bad,reason",
    [
        (13, "WRONG_TYPE"),
        (True, "WRONG_TYPE"),
        (None, "WRONG_TYPE"),
        ([], "WRONG_TYPE"),
        ("0x0d", "BAD_HEX"),
        ("0XD", "BAD_HEX"),
        ("0xD", "BAD_HEX"),
        ("0x", "BAD_HEX"),
        ("-0x1", "BAD_HEX"),
        (hex(1 << 256), "OUT_OF_RANGE"),
    ],
)
def test_sequence_frame_unmodelled_input_word_indices_are_canonical_uint256(bad: Any, reason: str) -> None:
    """Frame markers use the same canonical integer encoding as log markers."""
    document = _userop_sequence()
    document["steps"][0]["expected"]["frames"][2]["unmodelledInputWords"][0] = bad
    _reject(_load_sequence, document, reason, "/steps/0/expected/frames/2/unmodelledInputWords/0")


@pytest.mark.parametrize(
    "markers,index",
    [
        (["0xe", "0xd"], 1),
        (["0xd", "0xd"], 1),
        (["0xd", "0xe", "0xe"], 2),
    ],
)
def test_sequence_inner_input_markers_decreasing_order_is_inconsistent(markers: list[str], index: int) -> None:
    """The first index not strictly above its predecessor is rejected, a repeated index included."""
    document = _userop_sequence()
    _load_sequence(document)
    document["steps"][0]["expected"]["frames"][2]["unmodelledInputWords"] = markers
    _reject(_load_sequence, document, "INCONSISTENT", f"/steps/0/expected/frames/2/unmodelledInputWords/{index}")


def test_sequence_inner_input_marked_word_must_be_zero() -> None:
    """A listed word cannot conceal a nonzero value in the stored frame input."""
    document = _userop_sequence()
    _load_sequence(document)
    frame = document["steps"][0]["expected"]["frames"][2]
    data = bytes.fromhex(frame["input"][2:])
    start = 4 + 32 * 13
    assert data[start : start + 32] == bytes(32)
    frame["input"] = _hex(data[:start] + word(1) + data[start + 32 :])
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/frames/2/unmodelledInputWords/0")


@pytest.mark.parametrize(
    "index,markers",
    [
        (2, []),
        (2, ["0xd"]),
        (2, ["0xe"]),
        (2, ["0xc", "0xd"]),
        (2, ["0xc", "0xd", "0xe"]),
        (0, ["0x5"]),
        (1, ["0x2"]),
    ],
)
def test_sequence_frame_input_markers_are_a_closed_list(index: int, markers: list[str]) -> None:
    """Only innerHandleOp carries markers, exactly its two words: none omitted, swapped or added."""
    document = _userop_sequence()
    _load_sequence(document)
    frame = document["steps"][0]["expected"]["frames"][index]
    # The extra markers name complete zero words, so no bounds/zero check can
    # reject them instead of the closed-list check: nonce and missingFunds.
    for marker in markers:
        start = 4 + 32 * int(marker, 16)
        assert bytes.fromhex(frame["input"][2:])[start : start + 32] == bytes(32)
    frame["unmodelledInputWords"] = markers
    _reject(_load_sequence, document, "INCONSISTENT", f"/steps/0/expected/frames/{index}/unmodelledInputWords")


def test_sequence_handle_ops_frame_index_beyond_frames_is_inconsistent() -> None:
    """An out-of-bounds frame reference has a format diagnostic, never IndexError."""
    document = _userop_sequence()
    _load_sequence(document)
    expected = document["steps"][0]["expected"]
    expected["userOps"][0]["frameIndex"] = hex(len(expected["frames"]))
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps/0/frameIndex")


def _two_handle_ops_sequence() -> dict[str, Any]:
    """Independently execute two empty bundles inside one signed native spend."""
    cfg = Config()
    base_state = _born_state(cfg)
    before = make_world(cfg, state=base_state)
    after = deepcopy(before)
    after.accounts[ORIGIN] = replace(after.accounts[ORIGIN], nonce=after.accounts[ORIGIN].nonce + 1)
    after.accounts[cfg.address].storage[STATE_SLOT] = base_state | 1
    bundle = handle_ops(())
    calls = ((EP, 0, bundle), (EP, 0, bundle))
    data = spend(cfg, calls=calls)
    document = _sequence()
    document["id"] = "sequence/two-empty-bundles"
    document["steps"][0]["action"] = action_json(world.Action(ORIGIN, cfg.address, 0, data, 10_000_000))
    document["steps"][0]["expected"] = {
        "status": "success",
        "returndata": "0x",
        "error": None,
        "post": world_json(after),
        "events": [
            {
                "address": _hex(EP),
                "topics": [_hex(keccak(text="BeforeExecution()"))],
                "data": "0x",
                "unmodelledWords": [],
            }
            for _ in range(2)
        ]
        + [
            {
                "address": _hex(cfg.address),
                "topics": [_hex(spend_digest(cfg.address, 1, 0, DEADLINE, calls))],
                "data": "0x",
                "unmodelledWords": [],
            }
        ],
        "frames": [
            _frame(0, ORIGIN, cfg.address, data, b""),
            _frame(1, cfg.address, EP, bundle, b""),
            _frame(2, EP, BENEFICIARY, b"", b""),
            _frame(1, cfg.address, EP, bundle, b""),
            _frame(2, EP, BENEFICIARY, b"", b""),
        ],
        "writes": [
            {
                "frameIndex": "0x0",
                "address": _hex(cfg.address),
                "slot": hex(STATE_SLOT),
                "value": hex(value),
                "reverted": False,
            }
            for value in (base_state | LOCK | 1, base_state | 1)
        ],
        "userOps": [{"frameIndex": hex(index), "status": "success", "results": []} for index in (1, 3)],
    }
    return document


def test_sequence_handle_ops_calls_must_follow_frame_order() -> None:
    """Two real calls cannot be reported in decreasing frame-index order."""
    document = _two_handle_ops_sequence()
    _load_sequence(document)
    result = world.apply_action(
        world.load_world(document["worlds"]["A"]["pre"]),
        context(),
        world.load_action(document["steps"][0]["action"]),
        profile=Profile.V04,
    )
    expected = document["steps"][0]["expected"]
    assert result.status == expected["status"] and result.returndata == b""
    assert world_json(result.world) == expected["post"]
    for field in ("events", "frames", "writes"):
        assert [world_json(item) for item in getattr(result, field)] == expected[field]
    assert [world_json(item) for item in result.user_ops] == expected["userOps"]
    document["steps"][0]["expected"]["userOps"].reverse()
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps/1/frameIndex")


@pytest.mark.parametrize("index", [1, 2, 3, 4])
def test_sequence_handle_ops_frame_index_must_name_handle_ops(index: int) -> None:
    """An in-bounds validation, inner, execution or compensation frame is not handleOps."""
    document = _userop_sequence()
    _load_sequence(document)
    document["steps"][0]["expected"]["userOps"][0]["frameIndex"] = hex(index)
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps/0/frameIndex")


def test_sequence_handle_ops_status_must_match_its_frame() -> None:
    """A grouping wrapper cannot report revert for its successful handleOps frame."""
    # Empty results remain valid for either status: the sole disagreement is
    # between the wrapper and its successful frame, not a child's success flag.
    document = _two_handle_ops_sequence()
    _load_sequence(document)
    document["steps"][0]["expected"]["userOps"][0]["status"] = "revert"
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps/0/status")


def test_sequence_handle_ops_frame_requires_a_grouped_result() -> None:
    """A real handleOps frame must not disappear from the per-call result list."""
    document = _userop_sequence()
    _load_sequence(document)
    document["steps"][0]["expected"]["userOps"] = []
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps")


@pytest.mark.parametrize("source", ["one", "two"])
def test_sequence_handle_ops_calls_cannot_repeat_a_frame_index(source: str) -> None:
    """A repeated frame index is not strictly increasing: the later entry is rejected."""
    document = _userop_sequence() if source == "one" else _two_handle_ops_sequence()
    _load_sequence(document)
    user_ops = document["steps"][0]["expected"]["userOps"]
    if source == "one":
        user_ops.append(deepcopy(user_ops[0]))
    else:
        user_ops[1]["frameIndex"] = user_ops[0]["frameIndex"]
    _reject(_load_sequence, document, "INCONSISTENT", "/steps/0/expected/userOps/1/frameIndex")
