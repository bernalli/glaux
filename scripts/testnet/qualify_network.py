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

The report is deterministic for a given set of replies: fixed check order, sorted
keys, no timestamps and no RPC URL (an override may embed a credential). The
HTTP transport refuses a redirected reply and a reply above `MAX_REPLY_BYTES`.

Usage::

    python -m scripts.testnet.qualify_network --networks arbitrum-sepolia,base-sepolia,ethereum-sepolia
        [--json-out FILE] [--rpc net=url] [--manifest FILE]

The return code is 0 when every requested network qualifies, 1 otherwise and 2
when the manifest cannot be read or is invalid.
"""

import argparse
import http.client
import json
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_utils import keccak

SCHEMA = "testnet-qualification/1"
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


def _scrub_url(message: str, url: str) -> str:
    """Return `message` with every echo of `url`, or of a part of it that may carry a credential, redacted.

    The parts are the network location, the host and the query, then, both as written in the URL and
    percent-decoded, the user name, the password, each query value of at least 4 characters and each path segment
    of at least 8. The parts are matched in one pass, ignoring case, the longest first.
    """
    parts = urllib.parse.urlsplit(url)
    username, password = parts.username or "", parts.password or ""
    secrets = {url, parts.netloc, parts.hostname or "", parts.query, username, password}
    secrets.update(urllib.parse.unquote(credential) for credential in (username, password))
    for pair in parts.query.split("&"):
        # The value as written and as decoded: a provider may echo either form.
        value = pair.partition("=")[2]
        secrets.update(form for form in (value, urllib.parse.unquote_plus(value)) if len(form) >= 4)
    for segment in parts.path.split("/"):
        secrets.update(form for form in (segment, urllib.parse.unquote(segment)) if len(form) >= 8)
    # One pass, so that a replacement is never scanned again; the placeholder comes first and maps to itself, which
    # keeps a short secret such as `red` from rewriting a placeholder that is already in the message.
    ordered = ("<redacted>", *sorted(secrets - {""}, key=lambda item: (-len(item), item)))
    pattern = re.compile("|".join(re.escape(item) for item in ordered), re.IGNORECASE)
    return pattern.sub(lambda match: "<redacted>", message)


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
    raise `RpcError`, which is not a transport failure.
    """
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
        message = _scrub_url(raw_message, url) if isinstance(raw_message, str) and raw_message else "malformed reply"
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


def qualify_network(
    network: Network,
    rpc_call: RpcCall = http_rpc_call,
    rpc_url: str | None = None,
    manifest: dict[str, Any] | None = None,
) -> dict:
    """Run every check against one network and return its report entry.

    With `manifest`, the checks `dag_nodes` and `account_init_hash` follow `p256_precompile`; a manifest whose DAG
    nodes are invalid raises `ValueError` before any request is sent.
    """
    url = rpc_url or network.rpc
    head: list[int] = []

    def call(method: str, params: list[Any]) -> Any:
        return rpc_call(url, method, params)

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
            ok, detail = False, {"error": str(exc)}
        checks.append({"name": name, "ok": ok, "detail": detail})
    return {
        "chain_id": network.chain_id,
        "rpc": "override" if rpc_url else "default",
        "qualified": all(check["ok"] for check in checks),
        "checks": checks,
    }


def build_report(
    names: list[str],
    rpc_call: RpcCall = http_rpc_call,
    urls: dict[str, str] | None = None,
    manifest: dict[str, Any] | None = None,
) -> dict:
    """Qualify the named networks, each on its default RPC unless `urls` overrides it, and return the report.

    With `manifest`, every network is also checked for the DAG of that manifest; a manifest whose DAG nodes are
    invalid raises `ValueError` before any request is sent.
    """
    if manifest is not None:
        extract_manifest_nodes(manifest)
    networks = {name: qualify_network(NETWORKS[name], rpc_call, (urls or {}).get(name), manifest) for name in names}
    qualified = all(entry["qualified"] for entry in networks.values())
    return {"schema": SCHEMA, "qualified": qualified, "networks": networks}


def main(argv: list[str] | None = None, rpc_call: RpcCall = http_rpc_call) -> int:
    """Run the command line and return the exit code."""
    parser = argparse.ArgumentParser(description="Qualify testnets for the deterministic deployment.")
    parser.add_argument("--networks", required=True, help="comma-separated names: " + ", ".join(NETWORKS))
    parser.add_argument("--json-out", type=Path, help="write the JSON report to this file instead of stdout")
    parser.add_argument("--rpc", action="append", default=[], metavar="NET=URL", help="override one network's RPC")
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
        if name not in names or not url.startswith(("https://", "http://")):
            parser.error("--rpc takes NET=URL with a requested network and an http(s) URL")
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

    report = build_report(names, rpc_call, overrides, manifest)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out is not None:
        args.json_out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    for name, entry in report["networks"].items():
        failed = ", ".join(check["name"] for check in entry["checks"] if not check["ok"])
        print(f"{name}: " + (f"NOT QUALIFIED ({failed})" if failed else "QUALIFIED"), file=sys.stderr)
    return 0 if report["qualified"] else 1


if __name__ == "__main__":
    sys.exit(main())
