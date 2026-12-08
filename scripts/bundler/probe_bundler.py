"""ERC-4337 v0.7 bundler acceptance probe.

Asks a bundler whether it serves EntryPoint v0.7 and whether it accepts gas
estimation for the UserOperations of three signature profiles, both when the
account is created by the operation ("birth") and when it already exists
("post_birth"). Every answer is reduced to one category, so that bundlers can
be compared.

The built-in payloads are unsigned. Addresses, factory data and signatures are
fixed public placeholders of the right shape: no key material is read or
produced. A bundler cannot validate them, so the built-in profiles probe two
things only: that EntryPoint v0.7 is reachable on the wire, and how the
bundler's errors are classified. They do not exercise the account's signature
validation, and so say nothing about the P-256 precompile at `0x100` at run
time.

`--ops-json PATH` replaces the built-in profiles with real signed
UserOperations of a deployed or counterfactual account. Those reach the
account's validation, so they do test the runtime `0x100` P-256 path. The file
holds a list of entries, or an object `{"operations": [...]}`; each entry is
`{"profile": LABEL, "phase": LABEL, "operation": {...}}`, where the operation
is sent unchanged as the first parameter of `eth_estimateUserOperationGas`.
The probe signs nothing: the operations are signed elsewhere.

The report never contains the RPC URL, which may embed an API key: every
message taken from the bundler or the transport is scrubbed of the URL and of
its secret-bearing parts before it is truncated.

Usage::

    python -m scripts.bundler.probe_bundler --rpc-url URL [--ops-json PATH] [--json-out FILE] [--dry-run]
"""

import argparse
import http.client
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
PHASES = ("birth", "post_birth")
ENTRYPOINTS_METHOD = "eth_supportedEntryPoints"
ESTIMATE_METHOD = "eth_estimateUserOperationGas"

ACCEPTED = "accepted"
PRECOMPILE_REJECTED = "precompile_0x100_rejected"
GAS_EXCEEDED = "verification_gas_exceeded"
AA_VALIDATION = "aa_validation_error"
RPC_OR_TRANSPORT = "rpc_or_transport_error"

OPCODE_VALIDATION_CODE = -32502  # ERC-4337 JSON-RPC: rejected by the ERC-7562 opcode validation
EXECUTION_REVERTED_CODE = -32521  # ERC-4337 JSON-RPC: reverted during the execution phase
BIRTH_EXTRA_VERIFICATION_GAS = 500_000
MESSAGE_LIMIT = 300
HTTP_TIMEOUT_SECONDS = 20.0
MAX_RESPONSE_BYTES = 1_048_576

P256_PRECOMPILE = 0x100
_LOW_ADDRESS_BOUND = 0x10000  # precompiles live at low addresses; larger hex literals are accounts or data

_AA_CODE = re.compile(r"\bAA\d{2}\b")
_GAS_AA_CODE = re.compile(r"\bAA(?:26|41)\b")
_RULE_VIOLATION = re.compile(r"erc[-\s]?7562", re.IGNORECASE)
_P256_NAME = re.compile(r"rip[-\s]?7212|eip[-\s]?7951|p256[-_\s]?verify", re.IGNORECASE)
_P256_CURVE = re.compile(r"p-?256|secp256r1", re.IGNORECASE)
_P256_FULL_ADDRESS = re.compile(r"\b0x0{37}100\b", re.IGNORECASE)
_P256_SHORT_ADDRESS = re.compile(r"\b0x0*100\b", re.IGNORECASE)
_P256_CALL_TARGET = re.compile(r'"(?:to|target|address|callee)"\s*:\s*"0x0*100"', re.IGNORECASE)
_PRECOMPILE_CONTEXT = re.compile(r"precompile|opcode", re.IGNORECASE)
_HEX_LITERAL = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_OUT_OF_GAS = re.compile(r"out\s+of\s+gas", re.IGNORECASE)
# The account's own verification gas: neither preVerificationGas nor paymasterVerificationGasLimit.
_ACCOUNT_GAS = r"(?<!pre)(?<!pre[-_\s])(?<!paymaster)(?<!paymaster[-_\s])verification[\s_]*gas(?:[\s_]*limit)?"
_VERIFICATION_GAS = re.compile(
    r"max(?:imum)?[\s_]*verification[\s_]*gas"
    rf"|(?:over|above|exceed\w*|too\s+little|too\s+much)\s+(?:the\s+)?(?:max(?:imum)?[\s_]*)?{_ACCOUNT_GAS}"
    rf"|{_ACCOUNT_GAS}\s*(?:is\s+|was\s+)?(?:exceed\w*|too\s+(?:high|low|small|large|little|much))",
    re.IGNORECASE,
)

_REDACTION_PLACEHOLDERS = ("<redacted-url>", "<redacted-host>", "<redacted-query>", "<redacted>")
_MIN_QUERY_VALUE_LENGTH = 4
_MIN_PATH_KEY_LENGTH = 8

#: A transport sends one JSON-RPC call and returns the decoded response object.
Transport = Callable[[str, list[Any]], dict[str, Any]]
#: One estimation to request: the profile label, the phase label and the JSON-RPC UserOperation.
Operation = tuple[str, str, dict[str, Any]]
_OPERATION_ENTRY_KEYS = frozenset({"profile", "phase", "operation"})


class TransportError(Exception):
    """The bundler could not be reached, or did not answer with a JSON object."""


@dataclass(frozen=True)
class Profile:
    """Placeholder shape of one signature profile: public constants only."""

    sender: str
    dummy_signature: str
    verification_gas: int


PLACEHOLDER_FACTORY = "0x" + "fa" * 20
PROFILES: dict[str, Profile] = {
    "p256_precompile_0x100": Profile("0x" + "a1" * 20, "0x" + "01" * 64, 200_000),
    "p256_software_fallback": Profile("0x" + "a2" * 20, "0x" + "01" * 64, 900_000),
    "secp256k1_raw": Profile("0x" + "a3" * 20, "0x" + "01" * 64 + "1b", 150_000),
}


@dataclass(frozen=True)
class Outcome:
    """The category of one bundler answer, with the evidence it was derived from."""

    category: str
    aa_code: str | None = None
    error_code: int | None = None
    verification_gas_limit: int | None = None
    message: str = ""


@dataclass(frozen=True)
class ProfileResult:
    profile: str
    phase: str
    outcome: Outcome


@dataclass(frozen=True)
class ProbeReport:
    entrypoint_supported: bool
    supported_entrypoints: list[str]
    entrypoint_error: str = ""
    results: list[ProfileResult] = field(default_factory=list)
    entrypoint: str = ENTRYPOINT_V07


def _truncate(text: str, limit: int) -> str:
    """Return `text` cut to at most `limit` characters."""
    return text[:limit]


def _redact_rpc_url(text: str, rpc_url: str) -> str:
    """Return `text` without the RPC URL or any of its secret-bearing parts.

    Scrubbed, longest match first and ignoring case: the whole URL (with and
    without its trailing slash), the credentials, the network location and the
    host, the query string and its parameter values, and the path segments
    long enough to be an API key. Call it before truncating: a secret cut in
    half by the truncation would no longer be recognized.
    """
    if not text or not rpc_url:
        return text
    secrets: dict[str, str] = {}

    def scrub(secret: str | None, placeholder: str, minimum: int = 1) -> None:
        if secret and len(secret) >= minimum:
            secrets.setdefault(secret.lower(), placeholder)

    scrub(rpc_url, "<redacted-url>")
    scrub(rpc_url.rstrip("/"), "<redacted-url>")
    try:
        parts = urllib.parse.urlsplit(rpc_url)
        hostname = parts.hostname
    except ValueError:
        parts = hostname = None
    if parts is not None:
        scrub(parts.netloc, "<redacted-host>")
        scrub(hostname, "<redacted-host>")
        scrub(parts.query, "<redacted-query>")
        for credential in (parts.username, parts.password):
            scrub(credential, "<redacted>")
            scrub(urllib.parse.unquote(credential or ""), "<redacted>")
        for pair in parts.query.split("&"):
            value = pair.partition("=")[2]
            scrub(value, "<redacted>", _MIN_QUERY_VALUE_LENGTH)
            scrub(urllib.parse.unquote_plus(value), "<redacted>", _MIN_QUERY_VALUE_LENGTH)
        for segment in parts.path.split("/"):
            scrub(segment, "<redacted>", _MIN_PATH_KEY_LENGTH)
            scrub(urllib.parse.unquote(segment), "<redacted>", _MIN_PATH_KEY_LENGTH)
    # One pass, so that a replacement is never scanned again; the placeholders come first and map to
    # themselves, which keeps a second redaction of the same text from rewriting them.
    ordered = (*_REDACTION_PLACEHOLDERS, *sorted(secrets, key=len, reverse=True))
    pattern = re.compile("|".join(re.escape(item) for item in ordered), re.IGNORECASE)

    def replace(match: re.Match[str]) -> str:
        found = match.group(0).lower()
        return found if found in _REDACTION_PLACEHOLDERS else secrets.get(found, "<redacted>")

    return pattern.sub(replace, text)


def build_user_operation(profile: str, phase: str) -> dict[str, str]:
    """Return the unsigned v0.7 JSON-RPC UserOperation of one profile and phase."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile: {profile}")
    if phase not in PHASES:
        raise ValueError(f"unknown phase: {phase}")
    spec = PROFILES[profile]
    birth = phase == "birth"
    operation = {"sender": spec.sender, "nonce": "0x0" if birth else "0x1"}
    if birth:
        operation["factory"] = PLACEHOLDER_FACTORY
        operation["factoryData"] = "0x" + format(list(PROFILES).index(profile), "064x")
    verification_gas = spec.verification_gas + (BIRTH_EXTRA_VERIFICATION_GAS if birth else 0)
    # Zero fees: the estimation then needs no prefund, so no deposit or balance is involved.
    operation.update(
        callData="0x",
        callGasLimit=hex(100_000),
        verificationGasLimit=hex(verification_gas),
        preVerificationGas=hex(100_000),
        maxFeePerGas="0x0",
        maxPriorityFeePerGas="0x0",
        signature=spec.dummy_signature,
    )
    return operation


def _custom_operation(profile: Any, phase: Any, operation: Any, label: str) -> Operation:
    """Return one checked custom operation; raise ValueError that names `label` for any other shape."""
    if not isinstance(profile, str) or not profile:
        raise ValueError(f'{label}: "profile" must be a non-empty string')
    if not isinstance(phase, str):
        raise ValueError(f'{label}: "phase" must be a string')
    if not isinstance(operation, dict) or not operation or not all(isinstance(key, str) for key in operation):
        raise ValueError(f'{label}: "operation" must be a non-empty JSON object')
    return profile, phase, dict(operation)


def load_custom_operations(path: Path | str) -> list[tuple[str, str, dict[str, Any]]]:
    """Read signed UserOperations from a JSON file and return them as `(profile, phase, operation)` triples.

    The file holds a non-empty list of entries, or an object whose single key `"operations"` holds that list. Each
    entry is an object with exactly a non-empty string `"profile"`, a string `"phase"` and a non-empty object
    `"operation"`: the v0.7 JSON-RPC UserOperation, sent as it is. Any other shape, an empty path, a file that
    cannot be read and a file that is not JSON raise ValueError; the message never echoes the content of the file.
    """
    # An empty path would otherwise resolve to the current directory.
    if not str(path).strip():
        raise ValueError("the path of the operations file is empty")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"the operations file cannot be read ({type(exc).__name__})") from exc
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("the operations file is not JSON") from exc
    if isinstance(document, dict):
        if set(document) != {"operations"}:
            raise ValueError('the operations file must be a list or an object with the single key "operations"')
        document = document["operations"]
    if not isinstance(document, list) or not document:
        raise ValueError("the operations file must hold a non-empty list of operations")
    operations = []
    for index, entry in enumerate(document):
        label = f"operations[{index}]"
        if not isinstance(entry, dict) or set(entry) != _OPERATION_ENTRY_KEYS:
            raise ValueError(f'{label} must be an object with exactly "profile", "phase" and "operation"')
        operations.append(_custom_operation(entry["profile"], entry["phase"], entry["operation"], label))
    return operations


def _planned_operations(profiles: Iterable[str], custom_operations: Sequence[Operation] | None) -> list[Operation]:
    """Return the estimations to request, in order: the custom operations when given, else the built-in profiles."""
    if custom_operations is None:
        names = [profiles] if isinstance(profiles, str) else list(profiles)
        return [(name, phase, build_user_operation(name, phase)) for name in names for phase in PHASES]
    if isinstance(custom_operations, (str, bytes, dict)) or not custom_operations:
        raise ValueError("custom_operations must be a non-empty sequence of (profile, phase, operation)")
    planned = []
    for index, entry in enumerate(custom_operations):
        label = f"custom_operations[{index}]"
        if not isinstance(entry, (tuple, list)) or len(entry) != 3:
            raise ValueError(f"{label} must be a (profile, phase, operation) triple")
        planned.append(_custom_operation(entry[0], entry[1], entry[2], label))
    return planned


def _rejects_p256_precompile(text: str, rule_violation: bool) -> bool:
    """Tell whether an error text blames the P-256 precompile at 0x100.

    A bare `0x100` is also an ordinary quantity, so it counts only as the full
    20-byte address, as the target of a call, next to a precompile/opcode
    wording, or inside an ERC-7562 rule violation. A rule violation that only
    says "precompile" counts unless it names another precompile address.
    """
    if _P256_NAME.search(text) or _P256_FULL_ADDRESS.search(text):
        return True
    if _P256_SHORT_ADDRESS.search(text):
        context = rule_violation or _PRECOMPILE_CONTEXT.search(text) is not None
        return context or _P256_CALL_TARGET.search(text) is not None
    if not rule_violation:
        return False
    if _P256_CURVE.search(text):
        return True
    addresses = {int(literal, 16) for literal in _HEX_LITERAL.findall(text)} - {P256_PRECOMPILE}
    names_other_precompile = any(address < _LOW_ADDRESS_BOUND for address in addresses)
    return "precompile" in text.lower() and not names_other_precompile


def classify_bundler_error(error_obj: Any, *, rpc_url: str = "") -> Outcome:
    """Map a JSON-RPC error object (None for no error) to exactly one category.

    The precedence is fixed: the 0x100 precompile, then the verification gas,
    then any other AAxx code, then everything else. An opcode-validation
    rejection counts as a precompile rejection only if it names the precompile.
    A bare "out of gas" counts as verification gas unless the error code says
    that the execution phase reverted. With `rpc_url` given, the message is
    scrubbed of that URL before it is truncated.
    """
    if error_obj is None:
        return Outcome(ACCEPTED)
    code, parts = None, [error_obj]
    if isinstance(error_obj, dict):
        code, parts = error_obj.get("code"), [error_obj.get("message"), error_obj.get("data")]
    code = code if isinstance(code, int) and not isinstance(code, bool) else None
    text = " ".join(
        part if isinstance(part, str) else json.dumps(part, sort_keys=True, default=str)
        for part in parts
        if part is not None
    )
    match = _AA_CODE.search(text)
    aa_code = match.group(0) if match else None
    rule_violation = code == OPCODE_VALIDATION_CODE or _RULE_VIOLATION.search(text) is not None
    out_of_gas = code != EXECUTION_REVERTED_CODE and _OUT_OF_GAS.search(text) is not None
    if _rejects_p256_precompile(text, rule_violation):
        category = PRECOMPILE_REJECTED
    elif _GAS_AA_CODE.search(text) or _VERIFICATION_GAS.search(text) or out_of_gas:
        category = GAS_EXCEEDED
    elif aa_code:
        category = AA_VALIDATION
    else:
        category = RPC_OR_TRANSPORT
    message = _truncate(_redact_rpc_url(text, rpc_url), MESSAGE_LIMIT)
    return Outcome(category, aa_code=aa_code, error_code=code, message=message)


def _parse_quantity(value: Any) -> int | None:
    """Return a non-negative integer from a JSON number or a hex/decimal string."""
    if isinstance(value, str):
        try:
            value = int(value, 16) if value.lower().startswith("0x") else int(value)
        except ValueError:
            return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def classify_estimate_response(response: Any, *, rpc_url: str = "") -> Outcome:
    """Classify one `eth_estimateUserOperationGas` response object."""
    if not isinstance(response, dict):
        return Outcome(RPC_OR_TRANSPORT, message="malformed JSON-RPC response")
    if response.get("error") is not None:
        return classify_bundler_error(response["error"], rpc_url=rpc_url)
    result = response.get("result")
    gas = _parse_quantity(result.get("verificationGasLimit")) if isinstance(result, dict) else None
    if gas is None:
        return Outcome(RPC_OR_TRANSPORT, message="result has no numeric verificationGasLimit")
    return Outcome(ACCEPTED, verification_gas_limit=gas)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect: the request body and the URL's API key never leave the probed origin."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirect rejected", headers, fp)


def _validate_rpc_url(rpc_url: str) -> None:
    """Raise ValueError unless `rpc_url` is a well-formed http(s) URL; the message never echoes the URL."""
    if not isinstance(rpc_url, str) or any(c.isspace() or ord(c) < 32 for c in rpc_url):
        raise ValueError("the RPC URL must not contain whitespace or control characters")
    try:
        parts = urllib.parse.urlsplit(rpc_url)
        hostname, _port = parts.hostname, parts.port  # reading the port validates it
    except ValueError:
        raise ValueError("the RPC URL has an invalid host or port") from None
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("the RPC URL must start with http:// or https://")
    if not hostname:
        raise ValueError("the RPC URL must name a host")


def _parse_body(raw: bytes) -> Any:
    """Return the JSON value of a response body; raise TransportError if it is oversized or not JSON."""
    if len(raw) > MAX_RESPONSE_BYTES:
        raise TransportError(f"the response body exceeds {MAX_RESPONSE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise TransportError("the response body is not JSON") from exc


def http_transport(rpc_url: str, *, timeout: float = HTTP_TIMEOUT_SECONDS) -> Transport:
    """Return a transport that posts JSON-RPC calls to an http(s) URL.

    Redirects are refused, at most MAX_RESPONSE_BYTES of a body are read, and
    every failure is raised as a TransportError whose text is free of the URL.
    """
    _validate_rpc_url(rpc_url)
    opener = urllib.request.build_opener(_NoRedirectHandler)

    def call(method: str, params: list[Any]) -> dict[str, Any]:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "erc4337-bundler-probe"}
        request = urllib.request.Request(rpc_url, data=body, headers=headers)
        status: int | None = None
        try:
            try:
                with opener.open(request, timeout=timeout) as response:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                # Bundlers may send the JSON-RPC error with a non-2xx status.
                try:
                    status, raw = exc.code, exc.read(MAX_RESPONSE_BYTES + 1)
                finally:
                    exc.close()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", None)
            detail = type(exc).__name__ if reason is None else str(reason) or type(reason).__name__
            raise TransportError(_truncate(_redact_rpc_url(detail, rpc_url), MESSAGE_LIMIT)) from exc
        if status is not None:
            if 300 <= status < 400:
                raise TransportError(f"HTTP {status}: redirect rejected")
            try:
                decoded = _parse_body(raw)
            except TransportError:
                decoded = None
            if isinstance(decoded, dict) and isinstance(decoded.get("error"), dict):
                return decoded
            raise TransportError(f"HTTP {status}")
        decoded = _parse_body(raw)
        if not isinstance(decoded, dict):
            raise TransportError("the response is not a JSON-RPC object")
        return decoded

    return call


def _safe_call(transport: Transport, method: str, params: list[Any], rpc_url: str = "") -> Any:
    """Return the response of one call, or the Outcome of a failed transport."""
    try:
        return transport(method, params)
    except (TransportError, http.client.HTTPException, OSError, ValueError) as exc:
        message = _redact_rpc_url(f"transport failure: {exc}", rpc_url)
        return Outcome(RPC_OR_TRANSPORT, message=_truncate(message, MESSAGE_LIMIT))


def _supported_entrypoints(transport: Transport, rpc_url: str = "") -> tuple[list[str], str]:
    """Return the EntryPoints the bundler lists, and an error text if it listed none."""
    response = _safe_call(transport, ENTRYPOINTS_METHOD, [], rpc_url)
    if isinstance(response, Outcome):
        return [], response.message
    if not isinstance(response, dict):
        return [], "malformed JSON-RPC response"
    if response.get("error") is not None:
        outcome = classify_bundler_error(response["error"], rpc_url=rpc_url)
        code = "" if outcome.error_code is None else f" {outcome.error_code}"
        return [], outcome.message or f"JSON-RPC error{code}"
    result = response.get("result")
    if not isinstance(result, list):
        return [], f"{ENTRYPOINTS_METHOD} did not return a list"
    return [entry for entry in result if isinstance(entry, str)], ""


def probe_bundler(
    rpc_url: str,
    profiles: Iterable[str],
    *,
    transport: Transport | None = None,
    custom_operations: Sequence[tuple[str, str, dict[str, Any]]] | None = None,
) -> ProbeReport:
    """Probe one bundler; with `transport` given, no socket is opened and `rpc_url` only drives the redaction.

    Without `custom_operations` the unsigned placeholder operation of every profile and phase is estimated: that
    probes the EntryPoint v0.7 wire and the classification of the bundler's errors. With `custom_operations`, a
    non-empty sequence of `(profile, phase, operation)`, those operations are estimated instead and `profiles` is
    not read: real signed UserOperations of a deployed or counterfactual account reach its signature validation.
    """
    # Built first: an unknown profile or a malformed custom operation is rejected before anything is sent.
    operations = _planned_operations(profiles, custom_operations)
    call = transport if transport is not None else http_transport(rpc_url)
    entrypoints, error = _supported_entrypoints(call, rpc_url)
    if ENTRYPOINT_V07.lower() not in {entry.lower() for entry in entrypoints}:
        entrypoint_error = _truncate(_redact_rpc_url(error, rpc_url), MESSAGE_LIMIT)
        return ProbeReport(False, entrypoints, entrypoint_error or "EntryPoint v0.7 is not served by this bundler")
    results = []
    for name, phase, operation in operations:
        response = _safe_call(call, ESTIMATE_METHOD, [operation, ENTRYPOINT_V07], rpc_url)
        outcome = response if isinstance(response, Outcome) else classify_estimate_response(response, rpc_url=rpc_url)
        results.append(ProfileResult(name, phase, outcome))
    return ProbeReport(True, entrypoints, results=results)


def dry_run_payloads(
    profiles: Iterable[str],
    *,
    custom_operations: Sequence[tuple[str, str, dict[str, Any]]] | None = None,
) -> list[dict[str, Any]]:
    """Return the estimation calls `probe_bundler` would send for the same arguments, in order."""
    return [
        {"profile": name, "phase": phase, "method": ESTIMATE_METHOD, "params": [operation, ENTRYPOINT_V07]}
        for name, phase, operation in _planned_operations(profiles, custom_operations)
    ]


def main(argv: list[str] | None = None) -> int:
    """Run the probe; return 0 if the bundler serves EntryPoint v0.7, else 1."""
    parser = argparse.ArgumentParser(
        prog="probe_bundler",
        description=(
            "ERC-4337 v0.7 bundler acceptance probe. The built-in profiles send unsigned placeholder operations: "
            "they probe that EntryPoint v0.7 is reachable on the wire and how the bundler's errors are classified, "
            "not the account's signature validation. Pass --ops-json to estimate real signed UserOperations of a "
            "deployed or counterfactual account, which test the runtime 0x100 P-256 validation."
        ),
    )
    parser.add_argument("--rpc-url", help="bundler JSON-RPC endpoint (http or https)")
    parser.add_argument("--json-out", help="also write the JSON document to this file")
    parser.add_argument("--dry-run", action="store_true", help="print the payloads that would be sent; send nothing")
    parser.add_argument(
        "--ops-json",
        metavar="PATH",
        help=(
            "estimate the signed UserOperations of this JSON file instead of the built-in placeholder profiles: a "
            'list of {"profile", "phase", "operation"} objects, or {"operations": [...]}'
        ),
    )
    args = parser.parse_args(argv)
    custom_operations: list[Operation] | None = None
    if args.ops_json is not None:
        try:
            # The string as given: `Path("")` is `.`, which would hide an empty path from the loader.
            custom_operations = load_custom_operations(args.ops_json)
        except ValueError as exc:
            parser.error(f"--ops-json: {exc}")
    status = 0
    if args.dry_run:
        document: Any = dry_run_payloads(PROFILES, custom_operations=custom_operations)
    elif not args.rpc_url:
        parser.error("--rpc-url is required unless --dry-run is given")
    else:
        try:
            report = probe_bundler(args.rpc_url, PROFILES, custom_operations=custom_operations)
        except ValueError as exc:
            parser.error(str(exc))
        document = asdict(report)
        status = 0 if report.entrypoint_supported else 1
    text = json.dumps(document, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())
