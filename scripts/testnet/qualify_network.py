"""Qualify public testnets for the deterministic deployment of the account core.

Every check is a read-only JSON-RPC request. For each requested network:

- `chain_id`: `eth_chainId` is the expected chain;
- `block_number`: `eth_blockNumber` returns a head above zero;
- `nick_factory`, `entrypoint_v07`: the deterministic deployment proxy and the
  EntryPoint v0.7 carry exactly the expected runtime code: its length and its
  keccak256 are pinned, so other code of the same length does not pass;
- `p256_precompile`: `0x100` accepts the valid probe vector with a 32-byte one
  and rejects the same vector with one digest bit flipped, so a contract that
  answers one to everything does not pass;
- `safe_singleton`, `safe_proxy_factory`: both Safe v1.4.1 contracts carry code;
- `fee_oracle`: the L1 fee oracle of an L2 answers a live read with the expected
  number of words (not applicable on an L1);
- `logs_window`: `eth_getLogs` for the `Discover` topic over the last 1000
  blocks answers, and a deep window either answers consistently or is refused.
  A refused deep window is reported but does not disqualify the network.

With a deployment manifest (`--manifest`), two more read-only checks run right
after `p256_precompile`:

- `dag_nodes`: each of the six deterministic CREATE2 contracts (`F`, `V`, `C`,
  `R`, `I`, `E`) carries code whose keccak256 is the runtime code hash that the
  manifest pins; a node is reported as `deployed`, `missing` or `mismatch`;
- `account_init_hash`: `initHash()` of `GlauxAccount` (`I`) returns the keccak256
  of the 62-byte clone creation code of that address.

The nodes are read from `nick_dag.nodes` of the manifest or, without it, from
`steps`. A manifest that cannot be read or whose nodes are invalid is refused
before any request is sent.

The last check probes the gas bounds of `GlauxAccount`:

- `call_overhead`: a read-only creation `eth_call` measures, inside the EVM of
  the network, the gas of a `CALL` with value to a cold empty account (cold
  access, value transfer, account creation) and of a cold `BALANCE` (the cold
  access that an EIP-7702 delegation adds). Two projections follow, one per
  bound of the account:

  - new account: a value call to an account with no balance and no code is
    guarded with `GlauxAccount.CALL_OVERHEAD_NEW_ACCOUNT` (250,000 gas). Its
    projection is the measured state-creation call, the measured cold access
    of the delegation and the local instructions (39,456 gas at the reference
    L1 pricing);
  - existing account: every other call is guarded with
    `GlauxAccount.CALL_OVERHEAD` (39,456 gas). Its projection is two measured
    cold accesses (the target and its delegation), the value transfer at its
    reference price (9,000 gas; the probe does not measure it apart from the
    account creation) and the local instructions (14,456 gas at the reference
    L1 pricing).

  The check fails when either projection exceeds its bound, and when the
  probe is unavailable: a network whose pricing is unknown is not qualified.
  A component priced above its reference (an L1 repricing, an L2 with its own
  schedule) is flagged with a warning even while both bounds still hold.
  The target of the `CALL` is a fresh random address drawn for each attempt
  and never reported. The probe itself checks that the target is empty
  (`EXTCODEHASH` is zero): a funded target would skip the account-creation
  charge and understate the overhead. A non-empty target is retried with a new
  one; when no target is empty, the probe is `unavailable`.

Every warning is listed under `warnings` of the network entry and printed on
standard error.

The report is deterministic for a given set of replies: fixed check order, sorted
keys, no timestamps and no RPC URL (an override may embed a credential). Every
error message is scrubbed of any URL and of the echoes of the endpoint
(`scripts.tools.rpc_url.redact`). An override must be `https://`; plain
`http://` needs `--allow-insecure-rpc`. The HTTP transport refuses a redirected
reply and a reply above `MAX_REPLY_BYTES`.

Usage::

    python -m scripts.testnet.qualify_network --networks arbitrum-sepolia,base-sepolia,ethereum-sepolia
        [--json-out FILE] [--rpc net=url] [--allow-insecure-rpc] [--manifest FILE]

The return code is 0 when every requested network qualifies, 1 otherwise and 2
when the arguments are invalid or the manifest cannot be read or is invalid.
"""

import argparse
import http.client
import json
import re
import secrets
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_utils import keccak

from scripts.tools.rpc_url import redact, validate_rpc_url

#: Version 2: `call_overhead` is a check that can disqualify, with one projection per bound of the account.
SCHEMA = "testnet-qualification/2"
NICK = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
NICK_RUNTIME_BYTES = 69
#: Runtime code of the deterministic deployment proxy, as hex, and its keccak256. The code starts with `PUSH32` of
#: `2**256 - 32`: the opcode `7f`, then 31 bytes `ff` and `e0`.
NICK_RUNTIME_HEX = "7f" + "ff" * 31 + "e03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
NICK_RUNTIME_KECCAK = "0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989"
ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
ENTRYPOINT_V07_RUNTIME_BYTES = 16035
#: keccak256 of the EntryPoint v0.7 runtime code as deployed.
ENTRYPOINT_V07_RUNTIME_KECCAK = "0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58"
#: Largest JSON-RPC reply body the HTTP transport reads.
MAX_REPLY_BYTES = 1_048_576
SAFE_V141_SINGLETON = "0x41675C099F32341bf84BFc5382aF534df5C7461a"
SAFE_PROXY_FACTORY = "0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67"
P256_PRECOMPILE = "0x0000000000000000000000000000000000000100"

# Probe vector of the P-256 precompile: calldata is `hash || r || s || x || y`.
PV_H = "547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e"
PV_H_NEG = "547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572f"
PV_R = "56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb"
PV_S = "1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d"
PV_X = "c9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6"
PV_Y = "0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f"
PROBE_VALID = "0x" + PV_H + PV_R + PV_S + PV_X + PV_Y
PROBE_INVALID = "0x" + PV_H_NEG + PV_R + PV_S + PV_X + PV_Y
WORD = 32
ONE = (1).to_bytes(WORD, "big")

#: topic0 of `event Discover(bytes32 indexed slotHash)`.
DISCOVER_TOPIC0 = "0x" + keccak(b"Discover(bytes32)").hex()
LOG_WINDOW = 1_000
DEEP_LOG_WINDOW = 100_000
#: Number of 32-byte words each fee oracle read returns.
FEE_ORACLE_WORDS = {"arb_gas_info": 6, "op_gas_price_oracle": 1}

#: Roles of the DAG nodes of a deployment manifest; the entry contract is written `E` or `Entry`.
DAG_ROLES = ("F", "V", "C", "R", "I")
DAG_ENTRY_ROLES = ("E", "Entry")
#: Selector of `initHash()`: `bytes4(keccak256("initHash()"))`.
INIT_HASH_SELECTOR = "0xbce633c5"
#: The 62-byte EIP-1167 clone creation code is this prefix, the 20-byte implementation address and this suffix.
CLONE_INIT_PREFIX = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
CLONE_INIT_SUFFIX = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
_CODEHASH = re.compile(r"0x[0-9a-fA-F]{64}")

#: `CALL_OVERHEAD` of `GlauxAccount`: the gas the account requires on top of a call's `minCallGas` for the `CALL`.
GLAUX_CALL_OVERHEAD = 39_456
#: `CALL_OVERHEAD_NEW_ACCOUNT` of `GlauxAccount`: the bound that replaces `CALL_OVERHEAD` for a call with value to an
#: account with no balance and no code, the call that creates the account.
GLAUX_CALL_OVERHEAD_NEW_ACCOUNT = 250_000
#: Reference pricing of its components (L1, Prague): cold account access (EIP-2929), value transfer, new account.
REFERENCE_COLD_ACCESS_GAS = 2_600
REFERENCE_VALUE_TRANSFER_GAS = 9_000
REFERENCE_NEW_ACCOUNT_GAS = 25_000
#: A `CALL` with value to a cold empty account: the state-creation call (36,600 gas).
REFERENCE_CREATION_CALL_GAS = REFERENCE_COLD_ACCESS_GAS + REFERENCE_VALUE_TRANSFER_GAS + REFERENCE_NEW_ACCOUNT_GAS
#: The rest of the bound: the local instructions of the account around the `CALL` (256 gas).
CALL_OVERHEAD_LOCAL_GAS = GLAUX_CALL_OVERHEAD - REFERENCE_CREATION_CALL_GAS - REFERENCE_COLD_ACCESS_GAS
#: Gas a `CALL` with value hands to the callee on top of the forwarded gas; an empty callee returns all of it.
CALL_STIPEND = 2_300
#: Gas of the probe's own instructions inside each measured window, at the reference pricing: five `PUSH1`, one
#: `DUP6`, one `PUSH20` and the closing `GAS` around the `CALL`; one `PUSH20` and the closing `GAS` around the
#: `BALANCE`. The value of the `CALL` is computed before its window and only copied into it by the `DUP6`, which is
#: priced like a `PUSH1`.
PROBE_CALL_WINDOW_LOCAL_GAS = 6 * 3 + 3 + 2
PROBE_BALANCE_WINDOW_LOCAL_GAS = 3 + 2
#: Address of the probe's cold access, derived from a fixed label: nobody holds a key for it and, untouched in the
#: call, it is cold. A cold `BALANCE` is priced the same whatever the account holds.
CALL_PROBE_COLD_ACCOUNT = "0x" + keccak(b"testnet-qualification/call-overhead/cold-account")[-20:].hex()
#: The target of the probe's `CALL` lies at or above this address, out of the range of the precompiles.
CALL_PROBE_MIN_TARGET = 0x10000
#: Attempts of the probe, each with a fresh target; when every target is non-empty the diagnostic is unavailable.
CALL_PROBE_ATTEMPTS = 3
#: Random draws for one target before giving up; a single draw is unusable with probability about 2**-144.
_CALL_PROBE_TARGET_DRAWS = 8
#: The single word the probe returns when its target is not empty. As a 32-byte reply it starts with `0x00`.
CALL_PROBE_NOT_EMPTY = 1
#: Byte offsets in the probe's creation code of the 20-byte target, pushed for the `CALL` and for the
#: `EXTCODEHASH` guard, and of the `JUMPDEST` of the reply that carries both windows.
CALL_PROBE_TARGET_OFFSETS = (0x0F, 0x4F)
CALL_PROBE_RETURN_DEST = 0x72
#: Gas limit of the probe call: the creation, the measured instructions and the 64-byte code deposit fit well below.
CALL_PROBE_GAS = 1_000_000
#: A measured window above this is not a gas amount of these instructions.
_CALL_PROBE_MAX_WINDOW = 10_000_000

#: Transport: `(url, method, params) -> result`, raising `RpcError` on any failure.
RpcCall = Callable[[str, str, list[Any]], Any]
Check = tuple[bool, dict[str, Any]]


class RpcError(Exception):
    """A JSON-RPC request failed in transport or returned an error object."""


@dataclass(frozen=True, slots=True)
class Network:
    """A testnet: chain id, default public RPC and L2 fee oracle `(kind, address, selector)`, if any."""

    name: str
    chain_id: int
    rpc: str
    fee_oracle: tuple[str, str, str] | None


NETWORKS = {
    network.name: network
    for network in (
        Network(
            "arbitrum-sepolia",
            421614,
            "https://sepolia-rollup.arbitrum.io/rpc",
            ("arb_gas_info", "0x000000000000000000000000000000000000006C", "0x41b247a8"),  # getPricesInWei()
        ),
        Network(
            "base-sepolia",
            84532,
            "https://sepolia.base.org",
            ("op_gas_price_oracle", "0x420000000000000000000000000000000000000F", "0x49948e0e"),  # getL1Fee(bytes)
        ),
        Network("ethereum-sepolia", 11155111, "https://ethereum-sepolia-rpc.publicnode.com", None),
    )
}


class _RedirectRejected(Exception):
    """An HTTP 30x reply was refused before any follow-up request was built."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect: no second request leaves for the redirect target, with or without a `Location`."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        if fp is not None:
            fp.close()
        raise _RedirectRejected(code)

    def http_error_301(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> None:
        if fp is not None:
            fp.close()
        raise _RedirectRejected(code)

    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def http_rpc_call(url: str, method: str, params: list[Any], timeout: float = 20.0) -> Any:
    """Send one JSON-RPC request over HTTP(S) and return its result.

    A redirect is refused by the opener before any follow-up request is sent, and a reply that does not come from
    the configured URL is refused as well. At most `MAX_REPLY_BYTES` of the reply are accepted. These refusals
    raise `RpcError`, which is not a transport failure. A URL that is not a well-formed http(s) URL is refused
    before anything is sent; whether plain `http://` is acceptable is decided by the caller (`qualify_network`).
    """
    try:
        validate_rpc_url(url, allow_insecure_http=True)
    except ValueError as exc:
        # The message never echoes the URL.
        raise RpcError(f"{method}: {exc}") from None
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "testnet-qualification/1"}
    try:
        request = urllib.request.Request(url, data=body, headers=headers)
        with _NO_REDIRECT_OPENER.open(request, timeout=timeout) as reply:
            status = getattr(reply, "status", None)
            final_url = getattr(reply, "geturl", lambda: url)()
            if (isinstance(status, int) and 300 <= status < 400) or final_url != url:
                raise RpcError(f"{method}: redirect rejected")
            raw = reply.read(MAX_REPLY_BYTES + 1)
            if len(raw) > MAX_REPLY_BYTES:
                raise RpcError(f"{method}: response exceeds {MAX_REPLY_BYTES} bytes")
            answer = json.loads(raw)
    except _RedirectRejected as exc:
        raise RpcError(f"{method}: redirect rejected") from exc
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # The URL stays out of the message: it may embed a credential.
        raise RpcError(f"{method}: transport failure ({type(exc).__name__})") from exc
    if not isinstance(answer, dict) or "result" not in answer or answer.get("error") is not None:
        error = answer.get("error") if isinstance(answer, dict) else None
        raw_message = error.get("message") if isinstance(error, dict) else None
        # A provider may echo the request URL in its error message: scrub it for the same reason.
        message = redact(raw_message, url) if isinstance(raw_message, str) and raw_message else "malformed reply"
        raise RpcError(f"{method}: {message}")
    return answer["result"]


def _data(value: Any) -> bytes:
    """Decode a `0x` byte-string result."""
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("malformed data result")
    return bytes.fromhex(value[2:])


def _quantity(value: Any) -> int:
    """Decode a `0x` quantity result."""
    if not isinstance(value, str) or not value.startswith("0x") or len(value) < 3:
        raise ValueError("malformed quantity result")
    return int(value[2:], 16)


def _check_code(
    call: Callable[[str, list[Any]], Any],
    address: str,
    expected: int | None,
    expected_keccak: str | None = None,
) -> Check:
    """Require code at `address`: exactly `expected` bytes, or any code when `expected` is None.

    With `expected_keccak` the keccak256 of the code must also be that `0x` hash: the length alone does not tell
    the expected contract from other code of the same size.
    """
    code = _data(call("eth_getCode", [address, "latest"]))
    code_keccak = "0x" + keccak(code).hex()
    ok = len(code) == expected if expected is not None else len(code) > 0
    ok = ok and (expected_keccak is None or code_keccak == expected_keccak.lower())
    detail: dict[str, Any] = {"address": address, "code_bytes": len(code), "code_keccak": code_keccak}
    if expected is not None:
        detail["expected_bytes"] = expected
    if expected_keccak is not None:
        detail["expected_keccak"] = expected_keccak.lower()
    return ok, detail


def _check_p256(call: Callable[[str, list[Any]], Any]) -> Check:
    """Require the precompile to accept the valid vector and to reject the flipped one."""
    valid = _data(call("eth_call", [{"to": P256_PRECOMPILE, "data": PROBE_VALID}, "latest"]))
    invalid = _data(call("eth_call", [{"to": P256_PRECOMPILE, "data": PROBE_INVALID}, "latest"]))
    accepts, rejects = valid == ONE, invalid in (b"", bytes(WORD))
    detail = {"address": P256_PRECOMPILE, "accepts_valid": accepts, "rejects_invalid": rejects}
    return accepts and rejects, detail | {"valid_reply": "0x" + valid.hex(), "invalid_reply": "0x" + invalid.hex()}


def _check_fee_oracle(call: Callable[[str, list[Any]], Any], oracle: tuple[str, str, str] | None) -> Check:
    """Require a well-formed live read of the L1 fee oracle; an L1 has none."""
    if oracle is None:
        return True, {"applicable": False}
    kind, address, selector = oracle
    data = selector
    if kind == "op_gas_price_oracle":
        sample = bytes.fromhex(PROBE_VALID[2:])
        padded = sample.ljust(-(-len(sample) // WORD) * WORD, b"\0")
        data += (WORD.to_bytes(WORD, "big") + len(sample).to_bytes(WORD, "big") + padded).hex()
    reply = _data(call("eth_call", [{"to": address, "data": data}, "latest"]))
    values = [str(int.from_bytes(reply[i : i + WORD], "big")) for i in range(0, len(reply) - WORD + 1, WORD)]
    ok = len(reply) == WORD * FEE_ORACLE_WORDS[kind]
    return ok, {"applicable": True, "kind": kind, "address": address, "reply_bytes": len(reply), "values": values}


def _check_logs(call: Callable[[str, list[Any]], Any], head: list[int]) -> Check:
    """Require the recent `Discover` window to answer; record whether the deep window answers too."""
    if not head:
        raise ValueError("head block unknown")

    def count(blocks: int) -> int:
        first = hex(max(head[0] - blocks + 1, 0))
        logs = call("eth_getLogs", [{"fromBlock": first, "toBlock": hex(head[0]), "topics": [DISCOVER_TOPIC0]}])
        if not isinstance(logs, list):
            raise ValueError("malformed log result")
        return len(logs)

    recent = count(LOG_WINDOW)
    try:
        deep: dict[str, Any] = {"accepted": True, "logs": count(DEEP_LOG_WINDOW)}
    except (RpcError, ValueError) as exc:
        deep = {"accepted": False, "error": str(exc)}
    # The deep window contains the recent one: fewer logs there means an inconsistent provider.
    ok = not deep["accepted"] or deep["logs"] >= recent
    detail = {"topic0": DISCOVER_TOPIC0, "recent_blocks": LOG_WINDOW, "recent_logs": recent}
    return ok, detail | {"deep_blocks": DEEP_LOG_WINDOW, "deep": deep}


def extract_manifest_nodes(manifest: dict[str, Any]) -> tuple[list[dict[str, str]], str]:
    """Return the six DAG nodes of a deployment manifest, in manifest order, and the address of `I`.

    The nodes are read from `nick_dag.nodes` or, when the manifest has none, from `steps`. Exactly six nodes are
    required: one per role `F`, `V`, `C`, `R` and `I`, plus the entry contract, written `E` or `Entry`. Each node
    must carry a `0x` address of 20 bytes and a `0x` runtime code hash of 32 bytes; a null hash, which `steps` holds
    for a runtime that the manifest does not materialize, is refused. A returned node keeps only `role`, `contract`
    and `address` as written and `runtime_codehash` in lower case. Any violation raises `ValueError`.
    """
    if not isinstance(manifest, dict):
        raise ValueError("the manifest is not a JSON object")
    dag = manifest.get("nick_dag")
    nodes = dag.get("nodes") if isinstance(dag, dict) else None
    if nodes is None:
        nodes = manifest.get("steps")
    if not isinstance(nodes, list) or len(nodes) != len(DAG_ROLES) + 1:
        raise ValueError("the manifest must list exactly 6 DAG nodes in `nick_dag.nodes` or in `steps`")
    normalized: list[dict[str, str]] = []
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise ValueError(f"DAG node {index} is not a JSON object")
        role, contract = node.get("role"), node.get("contract")
        address, codehash = node.get("address"), node.get("runtime_codehash")
        if not isinstance(role, str) or not role:
            raise ValueError(f"DAG node {index}: `role` must be a non-empty string")
        if not isinstance(contract, str) or not contract:
            raise ValueError(f"DAG node {index} ({role}): `contract` must be a non-empty string")
        if not isinstance(address, str) or _ADDRESS.fullmatch(address) is None:
            raise ValueError(f"DAG node {index} ({role}): `address` must be `0x` and 40 hex digits")
        if not isinstance(codehash, str) or _CODEHASH.fullmatch(codehash) is None:
            raise ValueError(f"DAG node {index} ({role}): `runtime_codehash` must be `0x` and 64 hex digits")
        normalized.append(
            {"role": role, "contract": contract, "address": address, "runtime_codehash": codehash.lower()}
        )
    # Six nodes over these six roles: each role is present exactly once.
    roles = sorted(node["role"] for node in normalized)
    if roles not in [sorted((*DAG_ROLES, entry)) for entry in DAG_ENTRY_ROLES]:
        raise ValueError("the DAG nodes must cover the roles F, V, C, R, I and E (or Entry) exactly once")
    return normalized, next(node["address"] for node in normalized if node["role"] == "I")


def _check_dag_nodes(call: Callable[[str, list[Any]], Any], nodes: list[dict[str, str]]) -> Check:
    """Require every DAG node to carry code whose keccak256 is the runtime code hash that the manifest pins."""
    results: list[dict[str, Any]] = []
    for node in nodes:
        raw = _data(call("eth_getCode", [node["address"], "latest"]))
        found = "0x" + keccak(raw).hex() if len(raw) > 0 else None
        if found is None:
            status = "missing"
        elif found == node["runtime_codehash"]:
            status = "deployed"
        else:
            status = "mismatch"
        results.append(
            {
                "role": node["role"],
                "contract": node["contract"],
                "address": node["address"],
                "status": status,
                "bytes": len(raw),
                "expected_codehash": node["runtime_codehash"],
                "found_codehash": found,
            }
        )
    return all(item["status"] == "deployed" for item in results), {"nodes": results}


def _check_init_hash(call: Callable[[str, list[Any]], Any], i_address: str) -> Check:
    """Require `initHash()` of `GlauxAccount` to be the keccak256 of the clone creation code of its address."""
    creation = CLONE_INIT_PREFIX + bytes.fromhex(i_address[2:]) + CLONE_INIT_SUFFIX
    expected_init_hash = "0x" + keccak(creation).hex()
    reply = _data(call("eth_call", [{"to": i_address, "data": INIT_HASH_SELECTOR}, "latest"]))
    found = "0x" + reply.hex()
    ok = len(reply) == WORD and found == expected_init_hash
    return ok, {"address": i_address, "expected": expected_init_hash, "found": found}


def _usable_call_probe_target(target: Any) -> bool:
    """Tell whether `target` is 20 bytes at or above `CALL_PROBE_MIN_TARGET` and not `CALL_PROBE_COLD_ACCOUNT`."""
    if not isinstance(target, bytes) or len(target) != 20:
        return False
    return int.from_bytes(target, "big") >= CALL_PROBE_MIN_TARGET and target.hex() != CALL_PROBE_COLD_ACCOUNT[2:]


def call_probe_initcode(target: bytes) -> str:
    """Return the creation code of the `CALL_OVERHEAD` probe for a 20-byte `target`, as `0x` hex.

    Run by a read-only creation `eth_call`, the code returns two words: the gas of each measured window (`GAS` before
    minus `GAS` after). The `CALL` sends one wei more than the creation holds (`SELFBALANCE + 1`, computed before the
    first window), forwards no gas and is charged in full before the transfer, which then always fails for lack of
    balance: the target is never credited, even when the creation address already holds a balance.

    After both windows the code reads `EXTCODEHASH(target)`, which is zero only for an account without balance,
    nonce and code (EIP-1052, EIP-161). Any other target skipped the account-creation charge, so the code then returns
    the single word `CALL_PROBE_NOT_EMPTY` instead of the windows. Either reply starts with a `0x00` byte, which a
    creation may return (EIP-3541). A target that is not 20 bytes, lies below `CALL_PROBE_MIN_TARGET` or is
    `CALL_PROBE_COLD_ACCOUNT` raises `ValueError`.
    """
    if not _usable_call_probe_target(target):
        raise ValueError("the call probe target must be 20 bytes above the precompiles and not the cold account")
    push_target = "73" + target.hex()
    return "0x" + "".join(
        (
            # Before the CALL window: its value.
            "47",  # 0x00 SELFBALANCE
            "6001",  # 0x01 PUSH1 1
            "01",  # 0x03 ADD: value = SELFBALANCE + 1
            # CALL window: 5 PUSH1, DUP6, PUSH20, CALL, GAS.
            "5a",  # 0x04 GAS: start of the CALL window
            "6000" * 4,  # 0x05 PUSH1 0, four times: retSize, retOffset, argsSize, argsOffset
            "85",  # 0x0d DUP6: the value
            push_target,  # 0x0e PUSH20 target, bytes 0x0f to 0x22
            "6000",  # 0x23 PUSH1 0: gas, none forwarded
            "f1",  # 0x25 CALL
            "5a",  # 0x26 GAS: end of the CALL window
            "90509003",  # 0x27 SWAP1 POP SWAP1 SUB: start minus end
            "600052",  # 0x2b PUSH1 0 MSTORE: the CALL window at 0x00
            # BALANCE window: PUSH20, BALANCE, GAS.
            "5a",  # 0x2e GAS: start of the BALANCE window
            "73" + CALL_PROBE_COLD_ACCOUNT[2:],  # 0x2f PUSH20 cold account, bytes 0x30 to 0x43
            "31",  # 0x44 BALANCE
            "5a",  # 0x45 GAS: end of the BALANCE window
            "90509003",  # 0x46 SWAP1 POP SWAP1 SUB: start minus end
            "602052",  # 0x4a PUSH1 0x20 MSTORE: the BALANCE window at 0x20
            # After both windows: the emptiness guard.
            "50",  # 0x4d POP: the value
            push_target,  # 0x4e PUSH20 target, bytes 0x4f to 0x62
            "3f",  # 0x63 EXTCODEHASH
            "15",  # 0x64 ISZERO
            f"60{CALL_PROBE_RETURN_DEST:02x}",  # 0x65 PUSH1 0x72
            "57",  # 0x67 JUMPI: an empty target jumps to the reply with both windows
            f"60{CALL_PROBE_NOT_EMPTY:02x}600052",  # 0x68 PUSH1 1 PUSH1 0 MSTORE: CALL_PROBE_NOT_EMPTY at 0x00
            "60206000f3",  # 0x6d PUSH1 0x20 PUSH1 0 RETURN: 32 bytes from 0x00
            "5b",  # 0x72 JUMPDEST
            "60406000f3",  # 0x73 PUSH1 0x40 PUSH1 0 RETURN: 64 bytes from 0x00
        )
    )


def _new_call_probe_target() -> bytes:
    """Draw a fresh random target for the call probe.

    Nobody holds a key for a random address and nobody can know it before the probe runs, so no third party can fund
    it in advance to hide the account-creation charge. A draw below `CALL_PROBE_MIN_TARGET` or equal to
    `CALL_PROBE_COLD_ACCOUNT` is drawn again; `ValueError` is raised when no usable draw comes.
    """
    for _ in range(_CALL_PROBE_TARGET_DRAWS):
        target = secrets.token_bytes(20)
        if _usable_call_probe_target(target):
            return target
    raise ValueError("no usable call probe target")


STATUS_WITHIN = "within_call_overhead"
STATUS_EXCEEDS = "exceeds_call_overhead"
STATUS_UNAVAILABLE = "unavailable"


def _bound(bound: int, projected: int) -> dict[str, Any]:
    """Return the assessment of one bound of the account against its projected overhead."""
    return {
        "bound": bound,
        "projected_gas": projected,
        "headroom_gas": bound - projected,
        "status": STATUS_EXCEEDS if projected > bound else STATUS_WITHIN,
    }


def unavailable_call_overhead(error: str) -> tuple[dict[str, Any], list[str]]:
    """Return the failed `call_overhead` detail and its warning for a probe that yielded no measurement."""
    detail = {
        "status": STATUS_UNAVAILABLE,
        "existing_account": {"bound": GLAUX_CALL_OVERHEAD},
        "new_account": {"bound": GLAUX_CALL_OVERHEAD_NEW_ACCOUNT},
        "error": error,
    }
    warning = (
        f"call_overhead: probe unavailable ({error}); CALL_OVERHEAD and CALL_OVERHEAD_NEW_ACCOUNT are not qualified "
        "on this network"
    )
    return detail, [warning]


def assess_call_overhead(call_window: int, balance_window: int) -> tuple[dict[str, Any], list[str]]:
    """Compare the two windows measured by `call_probe_initcode` with both call bounds of `GlauxAccount`.

    The state-creation call is charged its window less the probe's own instructions, plus the stipend that the empty
    callee handed back; the cold access is the `BALANCE` window less the probe's own instructions.

    - `new_account`: the state-creation call, the cold access of a delegation and the local instructions of the
      account, against `CALL_OVERHEAD_NEW_ACCOUNT`, the bound of a value call to an account with no balance and no
      code;
    - `existing_account`: two cold accesses (the target and its delegation), the value transfer at its reference
      price and the local instructions, against `CALL_OVERHEAD`, the bound of every other call. The probe does not
      measure the value transfer apart from the account creation, so the reference price stands in for it.

    `status` is `exceeds_call_overhead` when either projection exceeds its bound, the point below which a call's
    `minCallGas` is no longer guaranteed. Return the detail and its warnings: one per component priced above the
    reference and one per bound exceeded.
    """
    windows = (call_window, balance_window)
    if any(isinstance(window, bool) or not isinstance(window, int) for window in windows):
        raise ValueError("implausible call probe result")
    if not (PROBE_CALL_WINDOW_LOCAL_GAS <= call_window <= _CALL_PROBE_MAX_WINDOW):
        raise ValueError("implausible call probe result")
    if not (PROBE_BALANCE_WINDOW_LOCAL_GAS <= balance_window <= _CALL_PROBE_MAX_WINDOW):
        raise ValueError("implausible call probe result")
    state_creation = call_window - PROBE_CALL_WINDOW_LOCAL_GAS + CALL_STIPEND
    cold_access = balance_window - PROBE_BALANCE_WINDOW_LOCAL_GAS
    new_account = _bound(GLAUX_CALL_OVERHEAD_NEW_ACCOUNT, state_creation + cold_access + CALL_OVERHEAD_LOCAL_GAS)
    existing_account = _bound(
        GLAUX_CALL_OVERHEAD, 2 * cold_access + REFERENCE_VALUE_TRANSFER_GAS + CALL_OVERHEAD_LOCAL_GAS
    )
    exceeds = STATUS_EXCEEDS in (new_account["status"], existing_account["status"])
    detail: dict[str, Any] = {
        "status": STATUS_EXCEEDS if exceeds else STATUS_WITHIN,
        "existing_account": existing_account,
        "new_account": new_account,
        "state_creation_call_gas": {"measured": state_creation, "reference": REFERENCE_CREATION_CALL_GAS},
        "cold_access_gas": {"measured": cold_access, "reference": REFERENCE_COLD_ACCESS_GAS},
        "value_transfer_gas": {"reference": REFERENCE_VALUE_TRANSFER_GAS},
        "local_gas": CALL_OVERHEAD_LOCAL_GAS,
        "windows": {"call": call_window, "balance": balance_window},
    }
    warnings = []
    components = (
        ("a CALL with value to a cold empty account", state_creation, REFERENCE_CREATION_CALL_GAS),
        ("a cold account access", cold_access, REFERENCE_COLD_ACCESS_GAS),
    )
    for label, measured, reference in components:
        if measured > reference:
            excess = measured - reference
            warnings.append(
                f"call_overhead: {label} costs {measured} gas, {excess} above the L1 reference of {reference} "
                f"({100 * excess / reference:.1f}%): state creation or access is repriced on this network"
            )
    bounds = (
        ("a call to an existing account", existing_account, "CALL_OVERHEAD"),
        ("a value call to an empty account", new_account, "CALL_OVERHEAD_NEW_ACCOUNT"),
    )
    for label, assessed, name in bounds:
        if assessed["status"] == STATUS_EXCEEDS:
            projected, bound = assessed["projected_gas"], assessed["bound"]
            warnings.append(
                f"call_overhead: the projected CALL overhead of {projected} gas for {label} exceeds "
                f"GlauxAccount.{name} ({bound}) by {projected - bound} gas: a call's minCallGas is not guaranteed "
                "on this network"
            )
    return detail, warnings


def _probe_call_overhead(call: Callable[[str, list[Any]], Any]) -> tuple[dict[str, Any], list[str]]:
    """Run the probe in a read-only creation `eth_call` and assess the two windows it returns.

    Each attempt draws a fresh target. The reply `CALL_PROBE_NOT_EMPTY` says that the target was not empty, so its
    `CALL` was not charged the account creation: the attempt is discarded and the next one draws a new target. Once
    `CALL_PROBE_ATTEMPTS` targets were all non-empty, and for any reply other than two words, `ValueError` is raised;
    the caller then reports the diagnostic as unavailable. No target appears in the result or in an error.
    """
    not_empty = CALL_PROBE_NOT_EMPTY.to_bytes(WORD, "big")
    for _ in range(CALL_PROBE_ATTEMPTS):
        target = _new_call_probe_target()
        transaction = {"data": call_probe_initcode(target), "gas": hex(CALL_PROBE_GAS)}
        try:
            reply = _data(call("eth_call", [transaction, "latest"]))
        except RpcError as exc:
            # A provider may echo the request: the target stays out of the report.
            raise RpcError(re.sub(target.hex(), "<target>", str(exc), flags=re.IGNORECASE)) from exc
        if reply == not_empty:
            continue
        if len(reply) != 2 * WORD:
            raise ValueError("malformed call probe result")
        return assess_call_overhead(int.from_bytes(reply[:WORD], "big"), int.from_bytes(reply[WORD:], "big"))
    raise ValueError(f"call probe target not empty in {CALL_PROBE_ATTEMPTS} attempts")


def qualify_network(
    network: Network,
    rpc_call: RpcCall = http_rpc_call,
    rpc_url: str | None = None,
    manifest: dict[str, Any] | None = None,
    *,
    allow_insecure_rpc: bool = False,
) -> dict:
    """Run every check against one network and return its report entry.

    The URL must be `https://`, or plain `http://` with `allow_insecure_rpc`; any other URL raises `ValueError`,
    whose text never echoes the URL, before any request is sent. With `manifest`, the checks `dag_nodes` and
    `account_init_hash` follow `p256_precompile`; a manifest whose DAG nodes are invalid raises `ValueError` before
    any request is sent. The check `call_overhead` comes last: it fails when a projected overhead exceeds its bound
    or the probe is unavailable. Its warnings are listed under `warnings`.
    """
    url = rpc_url or network.rpc
    validate_rpc_url(url, allow_insecure_http=allow_insecure_rpc)
    head: list[int] = []

    def call(method: str, params: list[Any]) -> Any:
        try:
            return rpc_call(url, method, params)
        except RpcError as exc:
            # An injected transport may echo the URL: every message is scrubbed at the source.
            raise RpcError(redact(str(exc), url)) from exc

    def chain_id() -> Check:
        found = _quantity(call("eth_chainId", []))
        return found == network.chain_id, {"expected": network.chain_id, "found": found}

    def block_number() -> Check:
        head.append(_quantity(call("eth_blockNumber", [])))
        return head[0] > 0, {"head": head[0]}

    dag_checks: tuple[tuple[str, Callable[[], Check]], ...] = ()
    if manifest is not None:
        nodes, i_address = extract_manifest_nodes(manifest)
        dag_checks = (
            ("dag_nodes", lambda: _check_dag_nodes(call, nodes)),
            ("account_init_hash", lambda: _check_init_hash(call, i_address)),
        )
    plan: tuple[tuple[str, Callable[[], Check]], ...] = (
        ("chain_id", chain_id),
        ("block_number", block_number),
        ("nick_factory", lambda: _check_code(call, NICK, NICK_RUNTIME_BYTES, NICK_RUNTIME_KECCAK)),
        (
            "entrypoint_v07",
            lambda: _check_code(call, ENTRYPOINT_V07, ENTRYPOINT_V07_RUNTIME_BYTES, ENTRYPOINT_V07_RUNTIME_KECCAK),
        ),
        ("p256_precompile", lambda: _check_p256(call)),
        *dag_checks,
        ("safe_singleton", lambda: _check_code(call, SAFE_V141_SINGLETON, None)),
        ("safe_proxy_factory", lambda: _check_code(call, SAFE_PROXY_FACTORY, None)),
        ("fee_oracle", lambda: _check_fee_oracle(call, network.fee_oracle)),
        ("logs_window", lambda: _check_logs(call, head)),
    )
    checks = []
    for name, body in plan:
        try:
            ok, detail = body()
        except (RpcError, ValueError) as exc:
            ok, detail = False, {"error": redact(str(exc), url)}
        checks.append({"name": name, "ok": ok, "detail": detail})
    # The probe runs last; an exceeded bound and an unavailable probe both fail the check.
    try:
        call_overhead, warnings = _probe_call_overhead(call)
    except (RpcError, ValueError) as exc:
        call_overhead, warnings = unavailable_call_overhead(redact(str(exc), url))
    checks.append(
        {"name": "call_overhead", "ok": call_overhead["status"] == STATUS_WITHIN, "detail": call_overhead}
    )
    return {
        "chain_id": network.chain_id,
        "rpc": "override" if rpc_url else "default",
        "qualified": all(check["ok"] for check in checks),
        "checks": checks,
        "warnings": warnings,
    }


def build_report(
    names: list[str],
    rpc_call: RpcCall = http_rpc_call,
    urls: dict[str, str] | None = None,
    manifest: dict[str, Any] | None = None,
    *,
    allow_insecure_rpc: bool = False,
) -> dict:
    """Qualify the named networks, each on its default RPC unless `urls` overrides it, and return the report.

    Every URL is validated, and with `manifest` every network is also checked for the DAG of that manifest; an
    invalid URL or a manifest whose DAG nodes are invalid raises `ValueError` before any request is sent.
    """
    overrides = urls or {}
    for name in names:
        validate_rpc_url(overrides.get(name) or NETWORKS[name].rpc, allow_insecure_http=allow_insecure_rpc)
    if manifest is not None:
        extract_manifest_nodes(manifest)
    networks = {
        name: qualify_network(
            NETWORKS[name], rpc_call, overrides.get(name), manifest, allow_insecure_rpc=allow_insecure_rpc
        )
        for name in names
    }
    qualified = bool(networks) and all(entry["qualified"] for entry in networks.values())
    return {"schema": SCHEMA, "qualified": qualified, "networks": networks}


def main(argv: list[str] | None = None, rpc_call: RpcCall = http_rpc_call) -> int:
    """Run the command line and return the exit code."""
    parser = argparse.ArgumentParser(description="Qualify testnets for the deterministic deployment.")
    parser.add_argument("--networks", required=True, help="comma-separated names: " + ", ".join(NETWORKS))
    parser.add_argument("--json-out", type=Path, help="write the JSON report to this file instead of stdout")
    parser.add_argument(
        "--rpc", action="append", default=[], metavar="NET=URL", help="override one network's RPC (https://)"
    )
    parser.add_argument(
        "--allow-insecure-rpc",
        action="store_true",
        help="accept a plain http:// override (a local node, say): the URL and every request travel unencrypted",
    )
    parser.add_argument(
        "--manifest", type=Path, default=None, metavar="FILE", help="also verify the DAG of this deployment manifest"
    )
    args = parser.parse_args(argv)
    names = list(dict.fromkeys(name.strip() for name in args.networks.split(",") if name.strip()))
    if not names or any(name not in NETWORKS for name in names):
        parser.error("--networks must name one or more of: " + ", ".join(NETWORKS))
    overrides: dict[str, str] = {}
    for item in args.rpc:
        name, _, url = item.partition("=")
        if name not in names:
            parser.error("--rpc takes NET=URL with a requested network and an https:// URL")
        try:
            validate_rpc_url(url, allow_insecure_http=args.allow_insecure_rpc)
        except ValueError as exc:
            # The message never echoes the URL.
            parser.error(f"--rpc {name}: {exc}")
        overrides[name] = url
    manifest: dict[str, Any] | None = None
    if args.manifest is not None:
        # Read and validated here, before any request leaves; `ValueError` covers malformed JSON and UTF-8 as well.
        try:
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            extract_manifest_nodes(manifest)
        except (OSError, ValueError) as exc:
            print(f"qualify_network: invalid manifest: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2

    report = build_report(names, rpc_call, overrides, manifest, allow_insecure_rpc=args.allow_insecure_rpc)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    for name, entry in report["networks"].items():
        failed = ", ".join(check["name"] for check in entry["checks"] if not check["ok"])
        print(f"{name}: " + (f"NOT QUALIFIED ({failed})" if failed else "QUALIFIED"), file=sys.stderr)
        for warning in entry["warnings"]:
            print(f"{name}: WARNING {warning}", file=sys.stderr)
    return 0 if report["qualified"] else 1


if __name__ == "__main__":
    sys.exit(main())
