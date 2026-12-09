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

The RPC URL must be `https://`; plain `http://` (a local bundler, say) is
accepted only with `--allow-insecure-rpc`. The report never contains the RPC
URL, which may embed an API key: every message taken from the bundler or the
transport is scrubbed of any URL and of the endpoint's secret-bearing parts
(`scripts.tools.rpc_url.redact`) before it is truncated.

The exit status is 0 only when the bundler serves EntryPoint v0.7 and accepts
every estimation; any rejected or failed estimation exits 1, a usage error 2.

Usage::

    python -m scripts.bundler.probe_bundler --rpc-url URL [--ops-json PATH] [--json-out FILE] [--dry-run]
        [--allow-insecure-rpc]
"""

import argparse
import http.client
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from scripts.tools.rpc_url import redact, redact_and_truncate, validate_rpc_url

ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
PHASES = ("birth", "post_birth")
ENTRYPOINTS_METHOD = "eth_supportedEntryPoints"
ESTIMATE_METHOD = "eth_estimateUserOperationGas"

ACCEPTED = "accepted"
PRECOMPILE_REJECTED = "precompile_0x100_rejected"
GAS_EXCEEDED = "verification_gas_exceeded"
SIGNATURE_ERROR = "signature_error"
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
#: EntryPoint codes that report a verification gas limit exceeded (AA26, AA40, AA41).
_GAS_AA_CODES = frozenset({"AA26", "AA40", "AA41"})
#: EntryPoint codes that report a signature failure returned by the account (AA24) or the paymaster (AA34).
_SIGNATURE_AA_CODES = frozenset({"AA24", "AA34"})
_RULE_VIOLATION = re.compile(r"erc[-\s]?7562", re.IGNORECASE)
_P256_NAME = re.compile(r"rip[-\s]?7212|eip[-\s]?7951|p256[-_\s]?verify", re.IGNORECASE)
_P256_CURVE = re.compile(r"p-?256|secp256r1", re.IGNORECASE)
_P256_FULL_ADDRESS = re.compile(r"\b0x0{37}100\b", re.IGNORECASE)
_P256_SHORT_ADDRESS = re.compile(r"\b0x0*100\b", re.IGNORECASE)
_P256_CALL_TARGET = re.compile(r'"(?:to|target|address|callee)"\s*:\s*"0x0*100"', re.IGNORECASE)
_PRECOMPILE_CONTEXT = re.compile(r"precompile|opcode", re.IGNORECASE)
_HEX_LITERAL = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
# "OOG" counts, except in the EntryPoint hints "AA13 initCode failed or OOG" and "reverted (or OOG)": those say that
# the step failed, not that it ran out of gas.
_OUT_OF_GAS = re.compile(r"out\s+of\s+gas|(?<!\bor\s)\bOOG\b", re.IGNORECASE)
# The account's own verification gas: neither preVerificationGas nor paymasterVerificationGasLimit.
_ACCOUNT_GAS = r"(?<!pre)(?<!pre[-_\s])(?<!paymaster)(?<!paymaster[-_\s])verification[\s_]*gas(?:[\s_]*limit)?"
_VERIFICATION_GAS = re.compile(
    r"max(?:imum)?[\s_]*verification[\s_]*gas"
    rf"|(?:over|above|exceed\w*|too\s+little|too\s+much)\s+(?:the\s+)?(?:max(?:imum)?[\s_]*)?{_ACCOUNT_GAS}"
    rf"|{_ACCOUNT_GAS}\s*(?:is\s+|was\s+)?(?:exceed\w*|too\s+(?:high|low|small|large|little|much))",
    re.IGNORECASE,
)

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

    The precedence is fixed:

    1. the 0x100 precompile;
    2. a gas code of the EntryPoint (`AA26`, `AA40`, `AA41`);
    3. a signature code of the EntryPoint (`AA24`, `AA34`): the account or the paymaster returned normally with a
       signature failure, so the operation did not run out of gas, whatever else the bundler appends to the error;
       an out-of-gas validation surfaces as `AA23` or `AA26` instead;
    4. a message about the verification gas limit, "out of gas" or "OOG" (but not the EntryPoint hints "failed or
       OOG" and "reverted (or OOG)"), unless the error code says that the execution phase reverted;
    5. any other AAxx code;
    6. everything else.

    An opcode-validation rejection counts as a precompile rejection only if it names the precompile. The category is
    derived from the raw text; the message is then scrubbed of any URL and of the echoes of `rpc_url`, and only then
    truncated.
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
    aa_codes = _AA_CODE.findall(text)
    aa_code = aa_codes[0] if aa_codes else None
    rule_violation = code == OPCODE_VALIDATION_CODE or _RULE_VIOLATION.search(text) is not None
    out_of_gas = code != EXECUTION_REVERTED_CODE and _OUT_OF_GAS.search(text) is not None
    if _rejects_p256_precompile(text, rule_violation):
        category = PRECOMPILE_REJECTED
    elif gas_code := next((item for item in aa_codes if item in _GAS_AA_CODES), None):
        category = GAS_EXCEEDED
        aa_code = gas_code
    elif sig_code := next((item for item in aa_codes if item in _SIGNATURE_AA_CODES), None):
        category = SIGNATURE_ERROR
        aa_code = sig_code
    elif _VERIFICATION_GAS.search(text) or out_of_gas:
        category = GAS_EXCEEDED
    elif aa_code:
        category = AA_VALIDATION
    else:
        category = RPC_OR_TRANSPORT
    message = redact_and_truncate(text, MESSAGE_LIMIT, rpc_url)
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


def _parse_body(raw: bytes) -> Any:
    """Return the JSON value of a response body; raise TransportError if it is oversized or not JSON."""
    if len(raw) > MAX_RESPONSE_BYTES:
        raise TransportError(f"the response body exceeds {MAX_RESPONSE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise TransportError("the response body is not JSON") from exc


def http_transport(
    rpc_url: str, *, timeout: float = HTTP_TIMEOUT_SECONDS, allow_insecure_rpc: bool = False
) -> Transport:
    """Return a transport that posts JSON-RPC calls to an `https://` URL.

    A plain `http://` URL is accepted only with `allow_insecure_rpc`; any other URL raises ValueError, whose text
    never echoes the URL. Redirects are refused, at most MAX_RESPONSE_BYTES of a body are read, and every failure is
    raised as a TransportError whose text is free of any URL.
    """
    validate_rpc_url(rpc_url, allow_insecure_http=allow_insecure_rpc)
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
            raise TransportError(redact_and_truncate(detail, MESSAGE_LIMIT, rpc_url)) from exc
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
        message = redact_and_truncate(f"transport failure: {exc}", MESSAGE_LIMIT, rpc_url)
        return Outcome(RPC_OR_TRANSPORT, message=message)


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
    allow_insecure_rpc: bool = False,
) -> ProbeReport:
    """Probe one bundler; with `transport` given, no socket is opened and `rpc_url` only drives the redaction.

    Without `transport`, `rpc_url` must be `https://`, or plain `http://` with `allow_insecure_rpc`. Without
    `custom_operations` the unsigned placeholder operation of every profile and phase is estimated: that probes the
    EntryPoint v0.7 wire and the classification of the bundler's errors. With `custom_operations`, a non-empty
    sequence of `(profile, phase, operation)`, those operations are estimated instead and `profiles` is not read:
    real signed UserOperations of a deployed or counterfactual account reach its signature validation.
    """
    # Built first: an unknown profile or a malformed custom operation is rejected before anything is sent.
    operations = _planned_operations(profiles, custom_operations)
    call = transport if transport is not None else http_transport(rpc_url, allow_insecure_rpc=allow_insecure_rpc)
    entrypoints, error = _supported_entrypoints(call, rpc_url)
    if ENTRYPOINT_V07.lower() not in {entry.lower() for entry in entrypoints}:
        entrypoint_error = redact_and_truncate(error, MESSAGE_LIMIT, rpc_url)
        return ProbeReport(False, entrypoints, entrypoint_error or "EntryPoint v0.7 is not served by this bundler")
    results = []
    for name, phase, operation in operations:
        response = _safe_call(call, ESTIMATE_METHOD, [operation, ENTRYPOINT_V07], rpc_url)
        outcome = response if isinstance(response, Outcome) else classify_estimate_response(response, rpc_url=rpc_url)
        results.append(ProfileResult(name, phase, outcome))
    return ProbeReport(True, entrypoints, results=results)


def probe_failures(report: ProbeReport) -> list[str]:
    """Return one line per failure of `report`, empty only if EntryPoint v0.7 is served and every estimate accepted.

    A report without any estimation result fails as well: a probe that estimated nothing qualified nothing.
    """
    if not report.entrypoint_supported:
        return [f"entrypoint: {report.entrypoint_error or 'EntryPoint v0.7 is not served by this bundler'}"]
    if not report.results:
        return ["no estimation was requested"]
    return [
        f"{result.profile}/{result.phase}: {result.outcome.category}"
        + (f" ({result.outcome.aa_code})" if result.outcome.aa_code else "")
        for result in report.results
        if result.outcome.category != ACCEPTED
    ]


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
    """Run the probe; return 0 if the bundler serves EntryPoint v0.7 and accepts every estimation, else 1.

    A dry run returns 0; a usage error, an invalid `--ops-json` and a refused `--rpc-url` exit with status 2.
    """
    parser = argparse.ArgumentParser(
        prog="probe_bundler",
        description=(
            "ERC-4337 v0.7 bundler acceptance probe. The built-in profiles send unsigned placeholder operations: "
            "they probe that EntryPoint v0.7 is reachable on the wire and how the bundler's errors are classified, "
            "not the account's signature validation. Pass --ops-json to estimate real signed UserOperations of a "
            "deployed or counterfactual account, which test the runtime 0x100 P-256 validation."
        ),
    )
    parser.add_argument("--rpc-url", help="bundler JSON-RPC endpoint; must be https:// unless --allow-insecure-rpc")
    parser.add_argument(
        "--allow-insecure-rpc",
        action="store_true",
        help="accept a plain http:// --rpc-url (a local bundler, say): the URL and every request travel unencrypted",
    )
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
            # Checked here as well as by the transport: the URL is refused before anything is sent. The message
            # never echoes the URL.
            validate_rpc_url(args.rpc_url, allow_insecure_http=args.allow_insecure_rpc)
        except ValueError as exc:
            parser.error(f"--rpc-url: {exc}")
        try:
            report = probe_bundler(
                args.rpc_url,
                PROFILES,
                custom_operations=custom_operations,
                allow_insecure_rpc=args.allow_insecure_rpc,
            )
        except ValueError as exc:
            parser.error(redact(str(exc), args.rpc_url))
        document = asdict(report)
        failures = probe_failures(report)
        for failure in failures:
            print(f"probe_bundler: FAILED {redact(failure, args.rpc_url)}", file=sys.stderr)
        status = 1 if failures else 0
    text = json.dumps(document, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())
